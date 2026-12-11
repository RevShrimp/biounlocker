using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace BioUnlock.Service;

public static class PairingCli
{
    public static async Task<int> RunAsync()
    {
        Console.WriteLine("=== BioUnlock Laptop Pairing Wizard ===");
        Console.WriteLine();
        Console.WriteLine("Select connection mode:");
        Console.WriteLine("  1) Cloud Relay Server — Render.com / VPS (recommended, works with any VPN on Android)");
        Console.WriteLine("  2) Direct / LAN (built-in server on this laptop)");
        Console.Write($"Choice [{(ConfigStore.Load()?.Mode == "direct" ? "2" : "1")}]: ");
        var choice = Console.ReadLine()?.Trim();

        var existing = ConfigStore.Load() ?? new BioUnlockConfig();
        if (choice == "2")
            existing.Mode = "direct";
        else if (choice == "1" || string.IsNullOrEmpty(choice))
            existing.Mode = "relay";

        if (existing.Mode == "direct")
        {
            var detectedTs = DirectWebSocketServer.DetectTailscaleIpv4();
            var defaultHost = detectedTs ?? "100.x.y.z";
            if (detectedTs != null)
            {
                Console.WriteLine($"Detected Tailscale IPv4: {detectedTs}");
            }
            else
            {
                Console.WriteLine("Tip: Install & sign in to Tailscale on this laptop first so your 100.x.y.z IP is detected automatically.");
            }

            Console.Write($"Laptop Tailscale IP or MagicDNS hostname [{defaultHost}]: ");
            var host = Console.ReadLine()?.Trim();
            if (string.IsNullOrEmpty(host)) host = defaultHost;

            Console.Write($"Listen Port [{existing.ListenPort}]: ");
            var portStr = Console.ReadLine()?.Trim();
            if (int.TryParse(portStr, out var p) && p > 0 && p < 65536) existing.ListenPort = p;

            existing.RelayUrl = $"ws://{host}:{existing.ListenPort}/";

            if (string.IsNullOrWhiteSpace(existing.RelayToken))
            {
                existing.RelayToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))
                    .Replace('+', '-').Replace('/', '_').TrimEnd('=');
            }
        }
        else
        {
            Console.Write($"Relay WebSocket URL [{existing.RelayUrl}]: ");
            var relayUrl = Console.ReadLine()?.Trim();
            if (!string.IsNullOrEmpty(relayUrl)) existing.RelayUrl = relayUrl;

            Console.Write($"Relay Token (optional, Enter to skip) [{(string.IsNullOrEmpty(existing.RelayToken) ? "none" : "***")}]: ");
            var relayToken = Console.ReadLine()?.Trim();
            if (!string.IsNullOrEmpty(relayToken)) existing.RelayToken = relayToken;
        }

        Console.Write($"Windows Domain or '.' for local account [{existing.WindowsDomain}]: ");
        var domain = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(domain)) existing.WindowsDomain = domain;

        Console.Write($"Windows Username [{existing.WindowsUsername}]: ");
        var username = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(username)) existing.WindowsUsername = username;

        Console.Write("Windows Password (encrypted locally with DPAPI, never sent over network): ");
        var password = ReadMaskedPassword();
        Console.WriteLine();
        if (string.IsNullOrEmpty(password))
        {
            Console.WriteLine("ERROR: Password cannot be empty.");
            return 1;
        }

        existing.EncryptedPasswordBase64 = ConfigStore.EncryptPassword(password);
        ConfigStore.Save(existing);

        var pairingSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var pairingPayload = new
        {
            v = 1,
            relayUrl = existing.RelayUrl,
            relayToken = existing.RelayToken ?? "",
            deviceId = existing.DeviceId,
            deviceName = existing.DeviceName,
            pairingSecret
        };

        var payloadJson = JsonSerializer.Serialize(pairingPayload);
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var pairingUri = $"biounlock://pair?data={payloadB64}";

        var qrHtmlPath = Path.Combine(ConfigStore.ConfigDir, "pairing-qr.html");
        WriteQrHtml(qrHtmlPath, pairingUri, existing.DeviceName);

        Console.WriteLine();
        Console.WriteLine("Pairing URI (scan QR in browser or paste into Android app):");
        Console.WriteLine(pairingUri);
        Console.WriteLine();
        Console.WriteLine($"QR code page saved to: {qrHtmlPath}");
        Console.WriteLine("Open that HTML file in your browser and scan the QR code with the BioUnlock Android app.");
        Console.WriteLine("Waiting up to 5 minutes for phone pairing request...");

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));

        int exitCode = existing.Mode == "direct"
            ? await WaitForDirectPairingAsync(existing, pairingSecret, qrHtmlPath, cts.Token)
            : await WaitForRelayPairingAsync(existing, pairingSecret, qrHtmlPath, cts.Token);

        return exitCode;
    }

    private static async Task<int> WaitForDirectPairingAsync(
        BioUnlockConfig existing,
        string pairingSecret,
        string qrHtmlPath,
        CancellationToken ct)
    {
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://+:{existing.ListenPort}/");
        try
        {
            listener.Start();
        }
        catch (HttpListenerException ex)
        {
            Console.WriteLine($"ERROR: Could not listen on port {existing.ListenPort}: {ex.Message}");
            Console.WriteLine("Make sure you run as Administrator and stop BioUnlockService before re-pairing:");
            Console.WriteLine("  Stop-Service BioUnlockService");
            return 1;
        }

        Console.WriteLine($"Listening locally on port {existing.ListenPort} for direct pairing from Android...");
        using var reg = ct.Register(() => { try { listener.Stop(); } catch { } });

        var buffer = new byte[16 * 1024];

        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await listener.GetContextAsync();
            }
            catch
            {
                break;
            }

            if (!ctx.Request.IsWebSocketRequest)
            {
                ctx.Response.StatusCode = 200;
                ctx.Response.Close();
                continue;
            }

            if (!string.IsNullOrWhiteSpace(existing.RelayToken))
            {
                var token = ctx.Request.Headers["x-relay-token"] ?? ctx.Request.QueryString["token"] ?? "";
                if (token != existing.RelayToken)
                {
                    ctx.Response.StatusCode = 401;
                    ctx.Response.Close();
                    continue;
                }
            }

            var wsCtx = await ctx.AcceptWebSocketAsync(null);
            using var ws = wsCtx.WebSocket;

            while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                var res = await ws.ReceiveAsync(buffer, ct);
                if (res.MessageType == WebSocketMessageType.Close) break;

                var text = Encoding.UTF8.GetString(buffer, 0, res.Count);
                var node = JsonNode.Parse(text);
                var type = node?["type"]?.GetValue<string>();

                if (type == "register")
                {
                    await DirectWebSocketServer.SendJsonAsync(ws, new
                    {
                        type = "registered",
                        role = "phone",
                        deviceId = existing.DeviceId,
                        laptopOnline = true
                    }, ct);
                    continue;
                }

                if (type != "pair_request") continue;

                var receivedSecret = node?["pairingSecret"]?.GetValue<string>() ?? "";
                var pubKey = node?["publicKeySpkiBase64"]?.GetValue<string>() ?? "";
                var phoneName = node?["phoneName"]?.GetValue<string>() ?? "Android Phone";

                if (!CryptographicOperations.FixedTimeEquals(
                        Encoding.UTF8.GetBytes(receivedSecret),
                        Encoding.UTF8.GetBytes(pairingSecret)))
                {
                    await DirectWebSocketServer.SendJsonAsync(ws, new { type = "pair_error", message = "Invalid pairing secret." }, ct);
                    continue;
                }

                if (!CryptoVerifier.ValidatePublicKey(pubKey))
                {
                    await DirectWebSocketServer.SendJsonAsync(ws, new { type = "pair_error", message = "Invalid ECDSA public key." }, ct);
                    continue;
                }

                existing.PhonePublicKeySpkiBase64 = pubKey;
                existing.PhoneName = phoneName;
                existing.PairedAtUtc = DateTimeOffset.UtcNow;
                ConfigStore.Save(existing);

                await DirectWebSocketServer.SendJsonAsync(ws, new
                {
                    type = "pair_ok",
                    deviceId = existing.DeviceId,
                    deviceName = existing.DeviceName
                }, ct);

                try { File.Delete(qrHtmlPath); } catch { }
                Console.WriteLine();
                Console.WriteLine($"SUCCESS! Paired directly with phone '{phoneName}'.");
                Console.WriteLine($"Config saved to: {ConfigStore.ConfigPath}");
                Console.WriteLine("Now start the Windows Service: Start-Service BioUnlockService");
                return 0;
            }
        }

        Console.WriteLine("Pairing timed out.");
        return 1;
    }

    private static async Task<int> WaitForRelayPairingAsync(
        BioUnlockConfig existing,
        string pairingSecret,
        string qrHtmlPath,
        CancellationToken ct)
    {
        using var ws = new ClientWebSocket();
        if (!string.IsNullOrWhiteSpace(existing.RelayToken))
            ws.Options.SetRequestHeader("x-relay-token", existing.RelayToken);

        await ws.ConnectAsync(new Uri(existing.RelayUrl), ct);
        await RelayWorker.SendJsonAsync(ws, new
        {
            type = "register",
            role = "laptop",
            deviceId = existing.DeviceId
        }, ct);

        var buffer = new byte[16 * 1024];
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            var result = await ws.ReceiveAsync(buffer, ct);
            if (result.MessageType == WebSocketMessageType.Close) break;

            var text = Encoding.UTF8.GetString(buffer, 0, result.Count);
            var node = JsonNode.Parse(text);
            var type = node?["type"]?.GetValue<string>();
            if (type != "pair_request") continue;

            var phoneId = node?["_phoneId"]?.GetValue<string>();
            var receivedSecret = node?["pairingSecret"]?.GetValue<string>() ?? "";
            var pubKey = node?["publicKeySpkiBase64"]?.GetValue<string>() ?? "";
            var phoneName = node?["phoneName"]?.GetValue<string>() ?? "Android Phone";

            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(receivedSecret),
                    Encoding.UTF8.GetBytes(pairingSecret)))
            {
                await RelayWorker.SendJsonAsync(ws, new
                {
                    type = "pair_error",
                    _phoneId = phoneId,
                    message = "Invalid pairing secret."
                }, ct);
                Console.WriteLine("Rejected pair_request with invalid secret.");
                continue;
            }

            if (!CryptoVerifier.ValidatePublicKey(pubKey))
            {
                await RelayWorker.SendJsonAsync(ws, new
                {
                    type = "pair_error",
                    _phoneId = phoneId,
                    message = "Invalid ECDSA public key."
                }, ct);
                Console.WriteLine("Rejected pair_request with invalid public key.");
                continue;
            }

            existing.PhonePublicKeySpkiBase64 = pubKey;
            existing.PhoneName = phoneName;
            existing.PairedAtUtc = DateTimeOffset.UtcNow;
            ConfigStore.Save(existing);

            await RelayWorker.SendJsonAsync(ws, new
            {
                type = "pair_ok",
                _phoneId = phoneId,
                deviceId = existing.DeviceId,
                deviceName = existing.DeviceName
            }, ct);

            try { File.Delete(qrHtmlPath); } catch { }

            Console.WriteLine();
            Console.WriteLine($"SUCCESS! Paired with phone '{phoneName}'.");
            Console.WriteLine($"Config saved to: {ConfigStore.ConfigPath}");
            Console.WriteLine("Now start the Windows Service: Start-Service BioUnlockService");
            return 0;
        }

        Console.WriteLine("Pairing timed out or connection closed.");
        return 1;
    }

    private static string ReadMaskedPassword()
    {
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
            {
                sb.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }
        return sb.ToString();
    }

    private static void WriteQrHtml(string path, string uri, string deviceName)
    {
        var escapedUri = WebUtility.HtmlEncode(uri);
        var jsUri = JsonSerializer.Serialize(uri);
        var html = $$"""
            <!doctype html>
            <html lang="ru">
            <head>
              <meta charset="utf-8" />
              <title>BioUnlock Pairing — {{WebUtility.HtmlEncode(deviceName)}}</title>
              <script src="https://cdn.jsdelivr.net/npm/qrcode@1.5.4/build/qrcode.min.js"></script>
              <style>
                body { font-family: system-ui, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 100vh; background: #0f172a; color: #f8fafc; margin: 0; }
                .card { background: #1e293b; padding: 2rem; border-radius: 16px; text-align: center; max-width: 480px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
                canvas { background: #fff; padding: 12px; border-radius: 12px; margin: 1rem 0; }
                code { display: block; word-break: break-all; background: #0f172a; padding: 0.75rem; border-radius: 8px; font-size: 0.75rem; color: #38bdf8; }
              </style>
            </head>
            <body>
              <div class="card">
                <h2>BioUnlock Pairing</h2>
                <p>Отсканируйте этот QR-код в приложении BioUnlock на Android для привязки ноутбука <b>{{WebUtility.HtmlEncode(deviceName)}}</b>.</p>
                <canvas id="qr"></canvas>
                <code>{{escapedUri}}</code>
              </div>
              <script>
                QRCode.toCanvas(document.getElementById('qr'), {{jsUri}}, { width: 280 });
              </script>
            </body>
            </html>
            """;
        File.WriteAllText(path, html, Encoding.UTF8);
    }
}
