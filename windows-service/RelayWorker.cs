using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace BioUnlock.Service;

public sealed class RelayWorker : BackgroundService
{
    private readonly ILogger<RelayWorker> _logger;
    private readonly UnlockPipeServer _pipeServer;
    private readonly CryptoVerifier _verifier;

    public RelayWorker(ILogger<RelayWorker> logger, UnlockPipeServer pipeServer, CryptoVerifier verifier)
    {
        _logger = logger;
        _pipeServer = pipeServer;
        _verifier = verifier;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _pipeServer.Start(stoppingToken);

        int backoffSeconds = 2;

        while (!stoppingToken.IsCancellationRequested)
        {
            var config = ConfigStore.Load();
            if (config is null || string.IsNullOrWhiteSpace(config.PhonePublicKeySpkiBase64))
            {
                _logger.LogWarning("BioUnlock is not paired yet. Run 'BioUnlock.Service.exe pair' as Administrator. Retrying in 10s...");
                await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
                continue;
            }

            try
            {
                if (config.Mode.Equals("direct", StringComparison.OrdinalIgnoreCase))
                {
                    var directServer = new DirectWebSocketServer(_logger, _pipeServer, _verifier);
                    await directServer.RunAsync(config, stoppingToken);
                }
                else
                {
                    await RunWebSocketSessionAsync(config, stoppingToken);
                }
                backoffSeconds = 2;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Relay connection lost. Reconnecting in {Delay}s...", backoffSeconds);
                await Task.Delay(TimeSpan.FromSeconds(backoffSeconds), stoppingToken);
                backoffSeconds = Math.Min(backoffSeconds * 2, 30);
            }
        }
    }

    private async Task RunWebSocketSessionAsync(BioUnlockConfig config, CancellationToken ct)
    {
        using var ws = new ClientWebSocket();
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
        if (!string.IsNullOrWhiteSpace(config.RelayToken))
        {
            ws.Options.SetRequestHeader("x-relay-token", config.RelayToken);
        }

        var uri = new Uri(config.RelayUrl);
        _logger.LogInformation("Connecting to relay server {Uri} as device {DeviceId}...", uri, config.DeviceId);
        await ws.ConnectAsync(uri, ct);

        await SendJsonAsync(ws, new
        {
            type = "register",
            role = "laptop",
            deviceId = config.DeviceId
        }, ct);

        _logger.LogInformation("Connected and registered with relay server. Waiting for unlock requests...");

        var buffer = new byte[16 * 1024];
        using var ms = new MemoryStream();

        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            ms.SetLength(0);
            WebSocketReceiveResult result;
            do
            {
                result = await ws.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    _logger.LogInformation("Relay closed connection: {Reason}", result.CloseStatusDescription);
                    return;
                }
                ms.Write(buffer, 0, result.Count);
            } while (!result.EndOfMessage);

            var text = Encoding.UTF8.GetString(ms.ToArray());
            await HandleMessageAsync(ws, config, text, ct);
        }
    }

    private async Task HandleMessageAsync(ClientWebSocket ws, BioUnlockConfig config, string rawJson, CancellationToken ct)
    {
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(rawJson);
        }
        catch
        {
            return;
        }

        var type = node?["type"]?.GetValue<string>();
        var phoneId = node?["_phoneId"]?.GetValue<string>();

        switch (type)
        {
            case "registered":
                _logger.LogInformation("Relay registration confirmed.");
                break;

            case "unlock_init":
            {
                var challenge = _verifier.CreateChallenge();
                _logger.LogInformation("Received unlock_init from phone {PhoneId}; issuing challenge {ChallengeId}", phoneId, challenge.ChallengeId);
                await SendJsonAsync(ws, new
                {
                    type = "unlock_challenge",
                    _phoneId = phoneId,
                    deviceId = config.DeviceId,
                    challengeId = challenge.ChallengeId,
                    nonceBase64 = challenge.NonceBase64,
                    screenLocked = _pipeServer.ConnectedProviders > 0
                }, ct);
                break;
            }

            case "unlock_response":
            {
                var challengeId = node?["challengeId"]?.GetValue<string>() ?? "";
                var signatureBase64 = node?["signatureBase64"]?.GetValue<string>() ?? "";

                if (!_verifier.VerifyAndConsume(challengeId, config.DeviceId, signatureBase64, config.PhonePublicKeySpkiBase64!, out var reason))
                {
                    _logger.LogWarning("Rejected unlock_response for {ChallengeId}: {Reason}", challengeId, reason);
                    await SendJsonAsync(ws, new
                    {
                        type = "unlock_result",
                        _phoneId = phoneId,
                        ok = false,
                        message = reason
                    }, ct);
                    return;
                }

                if (string.IsNullOrEmpty(config.EncryptedPasswordBase64))
                {
                    await SendJsonAsync(ws, new
                    {
                        type = "unlock_result",
                        _phoneId = phoneId,
                        ok = false,
                        message = "Windows password not configured on laptop."
                    }, ct);
                    return;
                }

                var password = ConfigStore.DecryptPassword(config.EncryptedPasswordBase64);
                var delivered = await _pipeServer.SendUnlockAsync(config.WindowsDomain, config.WindowsUsername, password, ct);

                _logger.LogInformation("Cryptographic fingerprint verified! Delivered unlock to LogonUI: {Delivered}", delivered);
                await SendJsonAsync(ws, new
                {
                    type = "unlock_result",
                    _phoneId = phoneId,
                    ok = delivered,
                    message = delivered
                        ? "Unlock command delivered to Windows."
                        : "Signature valid, but Windows lock screen is not active (or Credential Provider is not installed)."
                }, ct);
                break;
            }
        }
    }

    public static async Task SendJsonAsync(ClientWebSocket ws, object payload, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload));
        await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
    }
}
