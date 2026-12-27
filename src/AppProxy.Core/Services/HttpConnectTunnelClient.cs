using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public static class HttpConnectTunnelClient
{
    public static async Task<Stream> ConnectAsync(
        Stream baseStream,
        ProxyProfile proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        if (targetPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(targetPort), targetPort, "Target port must be between 1 and 65535.");
        }

        if (string.IsNullOrEmpty(targetHost) ||
            targetHost.Length > 255 ||
            targetHost.IndexOfAny(['/', '@', '\\']) >= 0 ||
            targetHost.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            throw new ArgumentException("Target host contains invalid characters for HTTP CONNECT.", nameof(targetHost));
        }

        Stream activeStream = baseStream;
        SslStream? ownedSsl = null;
        try
        {
            if (proxy.Protocol == ProxyProtocol.Https)
            {
                ownedSsl = new SslStream(baseStream, leaveInnerStreamOpen: false);
                await ownedSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = proxy.Host
                }, ct);
                activeStream = ownedSsl;
            }

            string formattedHost = IPAddress.TryParse(targetHost, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{targetHost}]"
                : targetHost;
            string authority = $"{formattedHost}:{targetPort}";

            var sb = new StringBuilder();
            sb.Append($"CONNECT {authority} HTTP/1.1\r\n");
            sb.Append($"Host: {authority}\r\n");
            sb.Append("Proxy-Connection: Keep-Alive\r\n");

            if (!string.IsNullOrEmpty(proxy.Username))
            {
                string rawCreds = $"{proxy.Username}:{proxy.Password}";
                string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCreds));
                sb.Append($"Proxy-Authorization: Basic {b64}\r\n");
            }
            sb.Append("\r\n");

            byte[] reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
            await activeStream.WriteAsync(reqBytes, ct);
            await activeStream.FlushAsync(ct);

            (string headerText, byte[] remainingBytes) = await ReadHttpResponseHeadersAsync(activeStream, ct);
            int firstLineEnd = headerText.IndexOf('\n');
            string statusLine = firstLineEnd > 0 ? headerText[..firstLineEnd].Trim() : headerText.Trim();

            string[] parts = statusLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !int.TryParse(parts[1], out int statusCode))
            {
                throw new IOException($"Malformed HTTP CONNECT response: {statusLine}");
            }

            if (statusCode is < 200 or >= 300)
            {
                throw new IOException($"HTTP CONNECT rejected with {statusLine}");
            }

            return remainingBytes.Length > 0
                ? new PrefixedReadStream(activeStream, remainingBytes)
                : activeStream;
        }
        catch
        {
            ownedSsl?.Dispose();
            throw;
        }
    }

    private static async Task<(string HeaderText, byte[] RemainingBytes)> ReadHttpResponseHeadersAsync(Stream stream, CancellationToken ct)
    {
        const int MaxHeaderBytes = 16384;
        byte[] readBuf = new byte[1024];
        using var headerMs = new MemoryStream(256);

        while (true)
        {
            int n = await stream.ReadAsync(readBuf, ct);
            if (n <= 0)
            {
                throw new EndOfStreamException("Unexpected EOF reading HTTP CONNECT response.");
            }

            int prevLen = (int)headerMs.Length;
            int searchStart = Math.Max(0, prevLen - 3);
            headerMs.Write(readBuf, 0, n);

            byte[] buffer = headerMs.GetBuffer();
            int totalLen = (int)headerMs.Length;
            int terminatorIdx = buffer.AsSpan(searchStart, totalLen - searchStart).IndexOf("\r\n\r\n"u8);
            if (terminatorIdx >= 0)
            {
                int headerEnd = searchStart + terminatorIdx + 4;
                if (headerEnd > MaxHeaderBytes)
                {
                    throw new IOException("HTTP CONNECT response headers exceeded 16 KB limit.");
                }

                string headerText = Encoding.ASCII.GetString(buffer, 0, headerEnd);
                int remainingLen = totalLen - headerEnd;
                byte[] remaining = remainingLen > 0 ? buffer.AsSpan(headerEnd, remainingLen).ToArray() : [];
                return (headerText, remaining);
            }

            if (totalLen >= MaxHeaderBytes)
            {
                throw new IOException("HTTP CONNECT response headers exceeded 16 KB limit.");
            }
        }
    }

    internal sealed class PrefixedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly byte[] _prefix;
        private int _prefixOffset;

        internal Stream InnerStream => _inner;

        public PrefixedReadStream(Stream inner, byte[] prefix)
        {
            _inner = inner;
            _prefix = prefix;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int remaining = _prefix.Length - _prefixOffset;
            if (remaining > 0)
            {
                int toCopy = Math.Min(count, remaining);
                Buffer.BlockCopy(_prefix, _prefixOffset, buffer, offset, toCopy);
                _prefixOffset += toCopy;
                return toCopy;
            }
            return _inner.Read(buffer, offset, count);
        }

        public override int Read(Span<byte> buffer)
        {
            int remaining = _prefix.Length - _prefixOffset;
            if (remaining > 0)
            {
                int toCopy = Math.Min(buffer.Length, remaining);
                _prefix.AsSpan(_prefixOffset, toCopy).CopyTo(buffer);
                _prefixOffset += toCopy;
                return toCopy;
            }
            return _inner.Read(buffer);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            int remaining = _prefix.Length - _prefixOffset;
            if (remaining > 0)
            {
                int toCopy = Math.Min(count, remaining);
                Buffer.BlockCopy(_prefix, _prefixOffset, buffer, offset, toCopy);
                _prefixOffset += toCopy;
                return Task.FromResult(toCopy);
            }
            return _inner.ReadAsync(buffer, offset, count, cancellationToken);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int remaining = _prefix.Length - _prefixOffset;
            if (remaining > 0)
            {
                int toCopy = Math.Min(buffer.Length, remaining);
                _prefix.AsSpan(_prefixOffset, toCopy).CopyTo(buffer.Span);
                _prefixOffset += toCopy;
                return ValueTask.FromResult(toCopy);
            }
            return _inner.ReadAsync(buffer, cancellationToken);
        }

        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => _inner.Write(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync() => _inner.DisposeAsync();
    }
}
