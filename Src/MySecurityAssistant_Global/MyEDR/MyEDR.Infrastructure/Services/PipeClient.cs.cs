/*// PipeClient.cs
using System;
using System.IO.Pipes;
using System.Text;
using System.Threading.Tasks;

public class PipeClient
{
    private readonly string _pipeName;

    public PipeClient(string pipeName)
    {
        _pipeName = pipeName;
    }

    public async Task<string> SendAsync(string json)
    {
        using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut);
        await pipe.ConnectAsync(1000);

        // Envoyer: [4 bytes length][json]
        var data = Encoding.UTF8.GetBytes(json);
        var lenBytes = BitConverter.GetBytes((uint)data.Length);
        await pipe.WriteAsync(lenBytes, 0, 4);
        await pipe.WriteAsync(data, 0, data.Length);
        await pipe.FlushAsync();

        // Lire: [4 bytes length][json]
        var lenBuf = new byte[4];
        await pipe.ReadAsync(lenBuf, 0, 4);
        var len = BitConverter.ToUInt32(lenBuf, 0);

        var buf = new byte[len];
        await pipe.ReadAsync(buf, 0, (int)len);

        return Encoding.UTF8.GetString(buf);
    }
}*/