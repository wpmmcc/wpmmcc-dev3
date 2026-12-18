param(
    [Parameter(Mandatory)][ValidatePattern('^wpmmcc-ci-qemu-[0-9a-f]{32}$')][string]$Name,
    [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port
)
$ErrorActionPreference = 'Stop'
# Authenticate each loopback forward before transferring the native pipe traffic.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

public static class QemuPipe {
    static async Task Serve(string name, int port, byte[] auth, CancellationToken stop) {
        while (!stop.IsCancellationRequested) {
            using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 12,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(stop);
            using var client = new TcpClient(AddressFamily.InterNetwork);
            using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(stop)) {
                connectTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                try {
                    await client.ConnectAsync(IPAddress.Loopback, port, connectTimeout.Token);
                } catch (OperationCanceledException) when (!stop.IsCancellationRequested) {
                    Console.Error.WriteLine($"QEMU Docker connection to 127.0.0.1:{port} timed out.");
                    continue;
                } catch (SocketException ex) {
                    Console.Error.WriteLine($"QEMU Docker connection to 127.0.0.1:{port} failed: {ex.Message}");
                    continue;
                }
            }
            using var connection = CancellationTokenSource.CreateLinkedTokenSource(stop);
            try {
                var stream = client.GetStream();
                await stream.WriteAsync(auth, connection.Token);
                var send = pipe.CopyToAsync(stream, connection.Token);
                var receive = stream.CopyToAsync(pipe, connection.Token);
                await Task.WhenAny(send, receive);
                connection.Cancel();
                await Task.WhenAll(send, receive);
            } catch (OperationCanceledException) {
            } catch (IOException) {
                // Docker closes keep-alive connections between CLI invocations.
            } catch (ObjectDisposedException) {
            }
        }
    }
    public static void Run(string name, int port) {
        var key = Console.ReadLine();
        if (key == null || key.Length != 64) throw new InvalidDataException();
        var auth = System.Text.Encoding.ASCII.GetBytes(key + "\n");
        using var stop = new CancellationTokenSource();
        var workers = new Task[12];
        for (int i = 0; i < workers.Length; ++i) workers[i] = Serve(name, port, auth, stop.Token);
        Console.ReadLine();
        stop.Cancel();
        var all = Task.WhenAll(workers);
        var completed = Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(5))).GetAwaiter().GetResult();
        if (completed != all) throw new TimeoutException("QEMU pipe workers did not stop within 5 seconds.");
        try { all.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) {}
    }
}
'@
[QemuPipe]::Run($Name, $Port)
