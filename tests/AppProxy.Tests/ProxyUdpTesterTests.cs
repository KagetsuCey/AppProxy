using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class ProxyUdpTesterTests
{
    [Fact]
    public async Task TestUdpAsync_HttpAndHttps_ReportsUnsupportedWithoutNetwork()
    {
        foreach (var protocol in new[] { ProxyProtocol.Http, ProxyProtocol.Https })
        {
            var proxy = new ProxyProfile { Protocol = protocol };
            var result = await ProxyUdpTester.TestUdpAsync(proxy);

            Assert.True(result.ProtocolUnsupported);
            Assert.False(result.Supported);
            Assert.Equal("Unsupported", proxy.UdpTestState);
            Assert.Equal("仅 TCP", proxy.UdpBadgeText);
            Assert.True(proxy.HasUdpTestInfo);
            Assert.False(proxy.IsUdpAvailable);
        }
    }

    [Fact]
    public async Task TestUdpAsync_VlessWithoutXray_ReportsError()
    {
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Vless };
        string missingPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "xray.exe");
        var result = await ProxyUdpTester.TestUdpAsync(proxy, xrayCorePath: missingPath);

        Assert.False(result.Supported);
        Assert.False(result.ProtocolUnsupported);
        Assert.Equal("Error", proxy.UdpTestState);
        Assert.Equal("缺少 Xray", proxy.UdpBadgeText);
    }

    [Fact]
    public async Task TestUdpAsync_Socks5_DetectsFullConeAndQuic443()
    {
        await using var mockServer = new MockSocks5ProbeServer(requireAuth: true, replyToQuic: true);
        var proxy = mockServer.Proxy;
        var result = await ProxyUdpTester.TestUdpAsync(proxy, mockServer.Options, bypassGlobalTun: false);

        Assert.True(result.Supported, result.ErrorMessage);
        Assert.False(result.IsVlessXudp);
        Assert.True(result.IsFullCone);
        Assert.True(result.SupportsQuic443);
        Assert.Equal("Ok", proxy.UdpTestState);
        Assert.True(proxy.IsUdpAvailable);
        Assert.StartsWith("UDP · Full-Cone · ", proxy.UdpBadgeText);
        Assert.Contains("Full-Cone", proxy.UdpTooltipText);
        Assert.Contains("QUIC (UDP:443): 可用", proxy.UdpTooltipText);
    }

    [Fact]
    public async Task TestUdpAsync_VlessViaTransportOverride_DetectsXudpFullConeSymmetricAndBlockedQuic()
    {
        await using (var mockServer = new MockSocks5ProbeServer())
        {
            var proxy = new ProxyProfile { Protocol = ProxyProtocol.Vless };
            var result = await ProxyUdpTester.TestUdpAsync(proxy, mockServer.Options,
                bypassGlobalTun: false, resolvedTransportOverride: mockServer.Proxy);

            Assert.True(result.Supported, result.ErrorMessage);
            Assert.True(result.IsVlessXudp);
            Assert.True(result.IsFullCone);
            Assert.False(result.SupportsQuic443);
            Assert.StartsWith("XUDP · Full-Cone · ", proxy.UdpBadgeText);
            Assert.Contains("模式: VLESS XUDP", proxy.UdpTooltipText);
            Assert.Contains("QUIC (UDP:443): 不可用或超时", proxy.UdpTooltipText);
        }

        await using (var mockServer = new MockSocks5ProbeServer(secondaryMappedPort: 40002, replyToQuic: true))
        {
            var proxy = new ProxyProfile { Protocol = ProxyProtocol.Vless };
            var result = await ProxyUdpTester.TestUdpAsync(proxy, mockServer.Options,
                bypassGlobalTun: false, resolvedTransportOverride: mockServer.Proxy);

            Assert.True(result.Supported, result.ErrorMessage);
            Assert.True(result.IsVlessXudp);
            Assert.False(result.IsFullCone);
            Assert.StartsWith("XUDP · Symmetric · ", proxy.UdpBadgeText);
        }
    }

    [Fact]
    public async Task TestUdpAsync_Socks5RejectsUdpAssociate_ReportsError()
    {
        await using var mockServer = new MockSocks5ProbeServer(rejectUdpAssociate: true);
        var proxy = mockServer.Proxy;
        var result = await ProxyUdpTester.TestUdpAsync(proxy, mockServer.Options, bypassGlobalTun: false);

        Assert.False(result.Supported);
        Assert.Contains("0x07", result.ErrorMessage);
        Assert.Equal("Error", proxy.UdpTestState);
        Assert.False(proxy.IsUdpAvailable);
        Assert.Equal("UDP 不可用", proxy.UdpBadgeText);
    }

    [Fact]
    public async Task ProxiesPageView_UdpDetectionControlsBindAndRenderOnSta()
    {
        Task check = Task.CompletedTask;
        await WpfTestHost.RunAsync(() => { check = CheckViewAsync(); });
        await check;

        static async Task CheckViewAsync()
        {
            var directory = Directory.CreateTempSubdirectory("AppProxyUdpTests_");
            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);
            try
            {
                var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
                service.Save(new AppConfig
                {
                    Proxies = [new ProxyProfile { Name = "Test HTTP", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 }]
                });
                using var vm = new MainViewModel(service);
                var httpProxy = Assert.Single(vm.Proxies);
                var view = new ProxiesPageView();
                var window = new Window
                {
                    DataContext = vm, Content = view, Width = 1000, Height = 800,
                    ShowActivated = false, ShowInTaskbar = false, Opacity = 0
                };

                try
                {
                    window.Show();
                    window.UpdateLayout();
                    var actionsButton = Assert.Single(VisualDescendants(view).OfType<Wpf.Ui.Controls.Button>(),
                        button => button.Name == "CardProxyActionsButton" && button.IsVisible);
                    Assert.NotNull(actionsButton);
                    var actionMenu = new ContextMenu();
                    view.PopulateProxyActionsMenu(actionMenu, vm, httpProxy);
                    var udpMenuItem = Assert.Single(actionMenu.Items.OfType<MenuItem>(),
                        item => Equals(item.Header, "检测 UDP / XUDP"));
                    Assert.Same(vm.TestProxyUdpCommand, udpMenuItem.Command);
                    Assert.Same(httpProxy, udpMenuItem.CommandParameter);

                    await vm.TestProxyUdpCommand.ExecuteAsync(httpProxy);
                    window.UpdateLayout();

                    Assert.Equal("Unsupported", httpProxy.UdpTestState);
                    Assert.Equal(1, vm.UdpTestedProxyCount);
                    Assert.Equal(0, vm.UdpAvailableProxyCount);
                    Assert.Equal("UDP/XUDP 检测: 0 / 1 可用", vm.ProxyUdpSummaryText);
                    var textBlocks = VisualDescendants(view).OfType<TextBlock>().ToArray();
                    Assert.Contains(textBlocks, text => text.IsVisible && text.Text == vm.ProxyUdpSummaryText);
                    Assert.Contains(textBlocks, text => text.IsVisible && text.Text == "仅 TCP");
                    listener.Flush();
                    Assert.Empty(traceOutput.ToString());
                }
                finally
                {
                    window.Close();
                }
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
                directory.Delete(recursive: true);
            }
        }
    }

    [Fact]
    public async Task ProxiesPageView_LayoutHasNoOverlapAtMinAndDefaultWidths()
    {
        await WpfTestHost.RunAsync(() =>
        {
            const double tolerance = 0.5;
            var directory = Directory.CreateTempSubdirectory("AppProxyProxiesLayoutTests_");
            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);

            try
            {
                var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
                using var vm = new MainViewModel(service);
                vm.Proxies.Add(new ProxyProfile
                {
                    Name = "Test VLESS", Protocol = ProxyProtocol.Vless, Host = "node-vless.example", Port = 443,
                    IsSelected = true, ExitIp = "192.0.2.1", UdpTestState = "Ok", UdpBadgeText = "XUDP · Full-Cone"
                });
                vm.Proxies.Add(new ProxyProfile
                {
                    Name = "Test SOCKS5", Protocol = ProxyProtocol.Socks5, Host = "node-socks.example", Port = 1080,
                    IsSelected = true, ExitIp = "192.0.2.2", UdpTestState = "Ok", UdpBadgeText = "UDP · Full-Cone"
                });
                vm.Proxies.Add(new ProxyProfile
                {
                    Name = "Test HTTP", Protocol = ProxyProtocol.Http, Host = "node-http.example", Port = 8080,
                    IsSelected = true, ExitIp = "192.0.2.3", UdpTestState = "Unsupported", UdpBadgeText = "仅 TCP"
                });
                vm.ProxySearchText = "node-";

                var view = new ProxiesPageView();
                var window = new Window
                {
                    DataContext = vm, Content = view, Width = 700, Height = 800,
                    ShowActivated = false, ShowInTaskbar = false, Opacity = 0
                };

                try
                {
                    window.Show();
                    var toolbar = Assert.IsType<Border>(view.FindName("ProxyToolbarBorder"));
                    var selectionBar = Assert.IsType<Border>(view.FindName("ProxySelectionBar"));
                    var list = Assert.IsType<ItemsControl>(view.FindName("ProxiesListControl"));
                    var selectAll = Assert.IsType<CheckBox>(view.FindName("SelectAllProxiesCheckBox"));
                    var summary = Assert.IsType<TextBlock>(view.FindName("ProxySelectionSummaryText"));

                    foreach (double width in new[] { 700d, 960d })
                    {
                        window.Width = width;
                        window.UpdateLayout();

                        Assert.True(selectionBar.IsVisible);
                        Assert.Equal(3, list.Items.Count);
                        Assert.True(Bounds(toolbar).Bottom <= Bounds(selectionBar).Top + tolerance,
                            $"Toolbar overlaps the selection bar at width {width}.");
                        Assert.True(Bounds(selectionBar).Bottom <= Bounds(list).Top + tolerance,
                            $"Selection bar overlaps the proxy list at width {width}.");
                        AssertButtonSpacing(toolbar, selectAll, width);
                        AssertButtonSpacing(selectionBar, summary, width);
                    }
                }
                finally
                {
                    window.Close();
                }

                listener.Flush();
                Assert.Empty(traceOutput.ToString());

                Rect Bounds(FrameworkElement element) => element.TransformToAncestor(view)
                    .TransformBounds(new Rect(new Size(element.ActualWidth, element.ActualHeight)));

                void AssertButtonSpacing(FrameworkElement bar, FrameworkElement label, double width)
                {
                    var buttons = VisualDescendants(bar).OfType<Wpf.Ui.Controls.Button>()
                        .Where(button => button.IsVisible).ToArray();
                    Assert.NotEmpty(buttons);
                    Assert.True(label.IsVisible);

                    for (int i = 0; i < buttons.Length; i++)
                    {
                        AssertNoOverlap(buttons[i], label, width);
                        for (int j = i + 1; j < buttons.Length; j++)
                        {
                            AssertNoOverlap(buttons[i], buttons[j], width);
                        }
                    }
                }

                void AssertNoOverlap(Wpf.Ui.Controls.Button button, FrameworkElement other, double width)
                {
                    Rect overlap = Rect.Intersect(Bounds(button), Bounds(other));
                    string otherName = other is Wpf.Ui.Controls.Button otherButton
                        ? otherButton.Content?.ToString() ?? otherButton.GetType().Name
                        : other.Name;
                    Assert.True(overlap.IsEmpty || overlap.Width <= tolerance || overlap.Height <= tolerance,
                        $"Button '{button.Content}' overlaps '{otherName}' at width {width}.");
                }
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
                directory.Delete(recursive: true);
            }
        });
    }

    private static IEnumerable<DependencyObject> VisualDescendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (var descendant in VisualDescendants(child))
                yield return descendant;
        }
    }

    private sealed class MockSocks5ProbeServer : IAsyncDisposable
    {
        private const string Loopback = "127.0.0.1";
        private const string TestUser = "mock-user";
        private const string TestPassword = "mock-password";
        private const int HeaderLength = 10;

        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly UdpClient _relay = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _controlTask;
        private readonly Task _relayTask;

        public MockSocks5ProbeServer(bool rejectUdpAssociate = false, bool requireAuth = false,
            ushort primaryMappedPort = 40001, ushort secondaryMappedPort = 40001, bool replyToQuic = false)
        {
            _listener.Start();
            Proxy = new ProxyProfile
            {
                Protocol = ProxyProtocol.Socks5, Host = Loopback, Port = ((IPEndPoint)_listener.LocalEndpoint).Port,
                Username = requireAuth ? TestUser : string.Empty,
                Password = requireAuth ? TestPassword : string.Empty
            };
            _controlTask = RunControlAsync(rejectUdpAssociate, requireAuth, _stop.Token);
            _relayTask = RunRelayAsync(primaryMappedPort, secondaryMappedPort, replyToQuic, _stop.Token);
        }

        public ProxyProfile Proxy { get; }

        public ProxyUdpProbeOptions Options { get; } = new(
            PrimaryDnsHost: Loopback, PrimaryDnsPort: 1053,
            SecondaryDnsHost: Loopback, SecondaryDnsPort: 1054,
            PrimaryStunHost: Loopback, PrimaryStunPort: 13478,
            SecondaryStunHost: Loopback, SecondaryStunPort: 13479,
            QuicHost: Loopback, QuicPort: 14443,
            AssociationTimeoutMs: 5000, DnsProbeTimeoutMs: 2000, SecondaryProbeTimeoutMs: 1500);

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            try
            {
                await Task.WhenAll(_controlTask, _relayTask);
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested)
            {
            }
            finally
            {
                _relay.Dispose();
                _listener.Stop();
                _stop.Dispose();
            }
        }

        private async Task RunControlAsync(bool rejectUdpAssociate, bool requireAuth, CancellationToken ct)
        {
            using var client = await _listener.AcceptTcpClientAsync(ct);
            using var stream = client.GetStream();
            byte[] greeting = await ReadAsync(stream, 2, ct);
            byte[] methods = await ReadAsync(stream, greeting[1], ct);
            byte method = requireAuth ? (byte)0x02 : (byte)0x00;
            if (greeting[0] != 0x05 || !methods.Contains(method))
            {
                await stream.WriteAsync(new byte[] { 0x05, 0xFF }, ct);
                return;
            }

            await stream.WriteAsync(new byte[] { 0x05, method }, ct);
            if (requireAuth)
            {
                byte[] auth = await ReadAsync(stream, 2, ct);
                byte[] username = await ReadAsync(stream, auth[1], ct);
                byte[] passwordLength = await ReadAsync(stream, 1, ct);
                byte[] password = await ReadAsync(stream, passwordLength[0], ct);
                bool accepted = auth[0] == 0x01 && Encoding.UTF8.GetString(username) == TestUser
                    && Encoding.UTF8.GetString(password) == TestPassword;
                await stream.WriteAsync(new byte[] { 0x01, accepted ? (byte)0 : (byte)1 }, ct);
                if (!accepted)
                    return;
            }

            byte[] request = await ReadAsync(stream, HeaderLength, ct);
            if (!request.AsSpan(0, 4).SequenceEqual(new byte[] { 0x05, 0x03, 0x00, 0x01 }))
                throw new InvalidDataException("Expected an IPv4 SOCKS5 UDP ASSOCIATE request.");

            byte[] reply = [0x05, rejectUdpAssociate ? (byte)0x07 : (byte)0x00, 0, 1, 127, 0, 0, 1, 0, 0];
            ushort relayPort = (ushort)((IPEndPoint)_relay.Client.LocalEndPoint!).Port;
            if (!rejectUdpAssociate)
                BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(8), relayPort);
            await stream.WriteAsync(reply, ct);

            // Keep the TCP association open until the tester closes it.
            if (!rejectUdpAssociate)
            {
                byte[] drain = new byte[1];
                while (await stream.ReadAsync(drain, ct) > 0) { }
            }
        }

        private async Task RunRelayAsync(ushort primaryMappedPort, ushort secondaryMappedPort,
            bool replyToQuic, CancellationToken ct)
        {
            byte[] loopbackHeader = [0, 0, 0, 1, 127, 0, 0, 1];
            while (true)
            {
                var datagram = await _relay.ReceiveAsync(ct);
                byte[] request = datagram.Buffer;
                if (request.Length < HeaderLength || !request.AsSpan().StartsWith(loopbackHeader))
                    continue;

                int port = BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(8));
                byte[]? payload = CreateProbeReply(port, request.AsSpan(HeaderLength),
                    primaryMappedPort, secondaryMappedPort, replyToQuic);
                if (payload is null)
                    continue;

                // The request header becomes the response's SOCKS5 source address and port.
                byte[] response = new byte[HeaderLength + payload.Length];
                request.AsSpan(0, HeaderLength).CopyTo(response);
                payload.CopyTo(response, HeaderLength);
                await _relay.SendAsync(response.AsMemory(), datagram.RemoteEndPoint, ct);
            }
        }

        private byte[]? CreateProbeReply(int port, ReadOnlySpan<byte> request, ushort primaryMappedPort,
            ushort secondaryMappedPort, bool replyToQuic)
        {
            if ((port == Options.PrimaryDnsPort || port == Options.SecondaryDnsPort) && request.Length >= 12)
            {
                byte[] response = request.ToArray();
                response[2] |= 0x80; // QR, preserving the transaction ID and question.
                return response;
            }

            if ((port == Options.PrimaryStunPort || port == Options.SecondaryStunPort) && request.Length == 20
                && BinaryPrimitives.ReadUInt16BigEndian(request) == 0x0001
                && BinaryPrimitives.ReadUInt32BigEndian(request[4..]) == 0x2112A442)
            {
                ushort mappedPort = port == Options.PrimaryStunPort ? primaryMappedPort : secondaryMappedPort;
                return CreateStunReply(request, mappedPort);
            }

            return port == Options.QuicPort && replyToQuic && request.Length >= 23
                && (request[0] & 0x80) != 0 && request[5] == 8 && request[14] == 8
                ? CreateQuicReply(request)
                : null;
        }

        private static byte[] CreateStunReply(ReadOnlySpan<byte> request, ushort mappedPort)
        {
            byte[] response = new byte[32];
            BinaryPrimitives.WriteUInt16BigEndian(response, 0x0101);
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), 12);
            request[4..].CopyTo(response.AsSpan(4)); // Cookie and transaction ID.
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(20), 0x0020); // XOR-MAPPED-ADDRESS
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(22), 8);
            response[25] = 0x01; // IPv4
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(26), (ushort)(mappedPort ^ 0x2112));
            BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(28), 0xCB00710Au ^ 0x2112A442u); // 203.0.113.10
            return response;
        }

        private static byte[] CreateQuicReply(ReadOnlySpan<byte> request)
        {
            byte[] response = new byte[27];
            response[0] = 0x80; // Long header, followed by version zero.
            response[5] = 8;
            request.Slice(15, 8).CopyTo(response.AsSpan(6));
            response[14] = 8;
            request.Slice(6, 8).CopyTo(response.AsSpan(15));
            BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(23), 1); // Advertise QUIC v1.
            return response;
        }

        private static async Task<byte[]> ReadAsync(NetworkStream stream, int length, CancellationToken ct)
        {
            byte[] bytes = new byte[length];
            await stream.ReadExactlyAsync(bytes, ct);
            return bytes;
        }
    }
}
