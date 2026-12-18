param(
    [Parameter(Mandatory)][ValidatePattern('^wpmmcc-ci-wsl2-[0-9a-f]{32}$')][string]$Distro
)
$ErrorActionPreference = 'Stop'
# The native client requires a Windows pipe. Each connection uses the same
# disposable guest's Unix socket, never a TCP listener or a Docker context.
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

public static class GuestPipe {
    static async Task Serve(string distro, CancellationToken stop) {
        while (!stop.IsCancellationRequested) {
            using var pipe = new NamedPipeServerStream(distro, PipeDirection.InOut, 12,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(stop);
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wsl.exe")) {
                UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true
            };
            foreach (var arg in new[] {"--distribution", distro, "--user", "root", "--cd", "/",
                "--exec", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME=/tmp/wpmmcc-ci-docker/home", "/usr/bin/docker", "--config",
                "/tmp/wpmmcc-ci-docker/client", "--host", "unix:///tmp/wpmmcc-ci-docker/docker.sock",
                "system", "dial-stdio"}) start.ArgumentList.Add(arg);
            using var client = Process.Start(start);
            using var connection = CancellationTokenSource.CreateLinkedTokenSource(stop);
            try {
                var send = pipe.CopyToAsync(client.StandardInput.BaseStream, connection.Token);
                var receive = client.StandardOutput.BaseStream.CopyToAsync(pipe, connection.Token);
                await Task.WhenAny(send, receive);
                connection.Cancel();
                client.StandardInput.Close();
                await Task.WhenAll(send, receive);
            } catch (OperationCanceledException) {
            } catch (IOException) {
                // Docker closes keep-alive connections between CLI invocations.
            } finally {
                if (!client.HasExited && !client.WaitForExit(1000)) client.Kill();
                client.WaitForExit();
            }
        }
    }
    public static void Run(string distro) {
        using var stop = new CancellationTokenSource();
        var workers = new Task[12];
        for (int i = 0; i < workers.Length; ++i) workers[i] = Serve(distro, stop.Token);
        Console.ReadLine();
        stop.Cancel();
        try { Task.WhenAll(workers).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) {}
    }
}
'@
[GuestPipe]::Run($Distro)
