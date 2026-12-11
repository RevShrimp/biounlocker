using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace BioUnlock.Service;

/// <summary>
/// Built-in WebSocket server for Direct / Tailscale mode.
/// Speaks the exact same protocol as the external relay server, so the Android app
/// connects straight to ws://<tailscale-ip>:8080/ without needing any cloud server.
/// </summary>
public sealed class DirectWebSocketServer
{
    private readonly ILogger _logger;
    private readonly UnlockPipeServer _pipeServer;
    private readonly CryptoVerifier _verifier;

    public DirectWebSocketServer(ILogger logger, UnlockPipeServer pipeServer, CryptoVerifier verifier)
    {
        _logger = logger;
        _pipeServer = pipeServer;
        _verifier = verifier;
    }

    public async Task RunAsync(BioUnlockConfig config, CancellationToken ct)
    {
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://+:{config.ListenPort}/");
        listener.Start();

        _logger.LogInformation("Direct WebSocket server listening on port {Port} (Tailscale/LAN mode).", config.ListenPort);

        using var reg = ct.Register(() =>
        {
            try { listener.Stop(); } catch { }
        });

        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await listener.GetContextAsync();
            }
            catch (HttpListenerException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "HttpListener accept error");
                await Task.Delay(500, ct);
                continue;
            }

            _ = Task.Run(() => HandleHttpContextAsync(ctx, config, ct), ct);
        }
    }

    private async Task HandleHttpContextAsync(HttpListenerContext ctx, BioUnlockConfig config, CancellationToken ct)
    {
        try
        {
            if (!ctx.Request.IsWebSocketRequest)
            {
                var body = Encoding.UTF8.GetBytes("BioUnlock Direct Service is running.\n");
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "text/plain; charset=utf-8";
                await ctx.Response.OutputStream.WriteAsync(body, ct);
                ctx.Response.Close();
                return;
            }

            if (!string.IsNullOrWhiteSpace(config.RelayToken))
            {
                var token = ctx.Request.Headers["x-relay-token"] ?? ctx.Request.QueryString["token"] ?? "";
                if (token != config.RelayToken)
                {
                    ctx.Response.StatusCode = 401;
                    ctx.Response.Close();
                    return;
                }
            }

            var wsCtx = await ctx.AcceptWebSocketAsync(subProtocol: null);
            using var ws = wsCtx.WebSocket;
            _logger.LogInformation("Phone connected directly from {Remote}", ctx.Request.RemoteEndPoint);

            await HandlePhoneWebSocketAsync(ws, config, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Direct client session ended");
        }
    }

    private async Task HandlePhoneWebSocketAsync(WebSocket ws, BioUnlockConfig config, CancellationToken ct)
    {
        var buffer = new byte[16 * 1024];
        using var ms = new MemoryStream();
        bool registered = false;

        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            ms.SetLength(0);
            WebSocketReceiveResult result;
            do
            {
                result = await ws.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "Bye", ct);
                    return;
                }
                ms.Write(buffer, 0, result.Count);
            } while (!result.EndOfMessage);

            var text = Encoding.UTF8.GetString(ms.ToArray());
            JsonNode? node;
            try { node = JsonNode.Parse(text); } catch { continue; }
            var type = node?["type"]?.GetValue<string>();

            switch (type)
            {
                case "ping":
                    await SendJsonAsync(ws, new { type = "pong", ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() }, ct);
                    break;

                case "register":
                {
                    var deviceId = node?["deviceId"]?.GetValue<string>() ?? "";
                    if (deviceId != config.DeviceId)
                    {
                        await SendJsonAsync(ws, new { type = "error", code = "WRONG_DEVICE", message = "Unknown deviceId for this laptop." }, ct);
                        continue;
                    }
                    registered = true;
                    await SendJsonAsync(ws, new
                    {
                        type = "registered",
                        role = "phone",
                        deviceId = config.DeviceId,
                        laptopOnline = true
                    }, ct);
                    break;
                }

                case "unlock_init":
                {
                    if (!registered)
                    {
                        await SendJsonAsync(ws, new { type = "error", code = "NOT_REGISTERED", message = "Register first" }, ct);
                        continue;
                    }
                    var challenge = _verifier.CreateChallenge();
                    _logger.LogInformation("Direct unlock_init received; issuing challenge {ChallengeId}", challenge.ChallengeId);
                    await SendJsonAsync(ws, new
                    {
                        type = "unlock_challenge",
                        deviceId = config.DeviceId,
                        challengeId = challenge.ChallengeId,
                        nonceBase64 = challenge.NonceBase64,
                        screenLocked = _pipeServer.ConnectedProviders > 0
                    }, ct);
                    break;
                }

                case "unlock_response":
                {
                    if (!registered) continue;
                    var challengeId = node?["challengeId"]?.GetValue<string>() ?? "";
                    var signatureBase64 = node?["signatureBase64"]?.GetValue<string>() ?? "";

                    if (!_verifier.VerifyAndConsume(challengeId, config.DeviceId, signatureBase64, config.PhonePublicKeySpkiBase64!, out var reason))
                    {
                        _logger.LogWarning("Rejected direct unlock_response for {ChallengeId}: {Reason}", challengeId, reason);
                        await SendJsonAsync(ws, new { type = "unlock_result", ok = false, message = reason }, ct);
                        continue;
                    }

                    if (string.IsNullOrEmpty(config.EncryptedPasswordBase64))
                    {
                        await SendJsonAsync(ws, new { type = "unlock_result", ok = false, message = "Windows password not configured." }, ct);
                        continue;
                    }

                    var password = ConfigStore.DecryptPassword(config.EncryptedPasswordBase64);
                    var delivered = await _pipeServer.SendUnlockAsync(config.WindowsDomain, config.WindowsUsername, password, ct);

                    _logger.LogInformation("Direct fingerprint verified! Delivered unlock to LogonUI: {Delivered}", delivered);
                    await SendJsonAsync(ws, new
                    {
                        type = "unlock_result",
                        ok = delivered,
                        message = delivered
                            ? "Unlock command delivered to Windows."
                            : "Signature valid, but Windows lock screen is not active (or Credential Provider is not installed)."
                    }, ct);
                    break;
                }
            }
        }
    }

    public static async Task SendJsonAsync(WebSocket ws, object payload, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload));
        await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
    }

    /// <summary>
    /// Detects the laptop's Tailscale IPv4 address (100.64.0.0/10 CGNAT range) if Tailscale is running.
    /// </summary>
    public static string? DetectTailscaleIpv4()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var b = ua.Address.GetAddressBytes();
                    // Tailscale assigns addresses in 100.64.0.0/10 (100.64.x.x - 100.127.x.x)
                    if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                    {
                        return ua.Address.ToString();
                    }
                }
            }
        }
        catch
        {
            // Ignore interface enumeration issues
        }
        return null;
    }
}
