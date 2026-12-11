using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace BioUnlock.Service;

/// <summary>
/// Local Named Pipe server (\\.\pipe\BioUnlockPipe) that communicates with the
/// BioUnlockCredentialProvider.dll loaded inside Windows LogonUI.exe (running as SYSTEM).
/// </summary>
public sealed class UnlockPipeServer : IDisposable
{
    public const string PipeName = "BioUnlockPipe";
    private readonly ILogger<UnlockPipeServer> _logger;
    private readonly ConcurrentDictionary<Guid, NamedPipeServerStream> _clients = new();
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;

    public UnlockPipeServer(ILogger<UnlockPipeServer> logger)
    {
        _logger = logger;
    }

    public int ConnectedProviders => _clients.Count;

    public void Start(CancellationToken stoppingToken)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token), _cts.Token);
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        _logger.LogInformation("Named pipe server listening on \\\\.\\pipe\\{PipeName}", PipeName);

        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                var pipeSecurity = CreateSecurePipeAcl();
                pipe = NamedPipeServerStreamAcl.Create(
                    PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 4096,
                    outBufferSize: 4096,
                    pipeSecurity);

                await pipe.WaitForConnectionAsync(ct);
                var clientId = Guid.NewGuid();
                _clients[clientId] = pipe;
                _logger.LogInformation("Credential Provider connected (client {ClientId}, total={Count})", clientId, _clients.Count);

                _ = Task.Run(() => MonitorClientDisconnectAsync(clientId, pipe, ct), ct);
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                _logger.LogError(ex, "Pipe accept error; retrying in 1s");
                try { await Task.Delay(1000, ct); } catch { break; }
            }
        }
    }

    private async Task MonitorClientDisconnectAsync(Guid clientId, NamedPipeServerStream pipe, CancellationToken ct)
    {
        var buffer = new byte[64];
        try
        {
            while (pipe.IsConnected && !ct.IsCancellationRequested)
            {
                int read = await pipe.ReadAsync(buffer, ct);
                if (read == 0) break;
            }
        }
        catch
        {
            // Expected on disconnect
        }
        finally
        {
            _clients.TryRemove(clientId, out _);
            pipe.Dispose();
            _logger.LogInformation("Credential Provider disconnected (client {ClientId}, total={Count})", clientId, _clients.Count);
        }
    }

    /// <summary>
    /// Broadcasts an UNLOCK command to all connected Credential Provider instances (LogonUI).
    /// Wire format (UTF-8): UNLOCK\t<domain>\t<username>\t<password>\n
    /// </summary>
    public async Task<bool> SendUnlockAsync(string domain, string username, string password, CancellationToken ct)
    {
        if (_clients.IsEmpty)
        {
            _logger.LogWarning("Unlock requested, but no Credential Provider is connected (is the screen locked?).");
            return false;
        }

        // Sanitize control chars just in case
        var safeDomain = domain.Replace("\t", "").Replace("\r", "").Replace("\n", "");
        var safeUser = username.Replace("\t", "").Replace("\r", "").Replace("\n", "");
        var safePass = password.Replace("\r", "").Replace("\n", "");
        var payload = Encoding.UTF8.GetBytes($"UNLOCK\t{safeDomain}\t{safeUser}\t{safePass}\n");

        bool delivered = false;
        foreach (var (clientId, pipe) in _clients.ToArray())
        {
            try
            {
                if (!pipe.IsConnected)
                {
                    _clients.TryRemove(clientId, out _);
                    pipe.Dispose();
                    continue;
                }

                await pipe.WriteAsync(payload, ct);
                await pipe.FlushAsync(ct);
                delivered = true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to write unlock payload to client {ClientId}", clientId);
                _clients.TryRemove(clientId, out _);
                pipe.Dispose();
            }
        }

        Array.Clear(payload);
        return delivered;
    }

    private static PipeSecurity CreateSecurePipeAcl()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return ps;
    }

    public void Dispose()
    {
        _cts?.Cancel();
        foreach (var (_, pipe) in _clients)
            pipe.Dispose();
        _clients.Clear();
    }
}
