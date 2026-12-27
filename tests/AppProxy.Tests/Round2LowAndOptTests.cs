using System.Net.NetworkInformation;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class Round2LowAndOptTests
{
    [Theory]
    [InlineData("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", false)]
    [InlineData("isatap.{1234}", "Microsoft ISATAP Adapter", false)]
    [InlineData("6to4 Adapter", "Microsoft 6to4 Adapter", false)]
    [InlineData("ip-https", "Microsoft IP-HTTPS Platform Adapter", false)]
    [InlineData("wintun0", "WireGuard Tunnel", true)]
    [InlineData("singbox_tun", "sing-tun Tunnel", true)]
    public void PhysicalNetworkSelector_IsTunOrVpnAdapter_ExcludesWindowsTransitionTunnels(
        string name, string description, bool expected)
    {
        Assert.Equal(expected, PhysicalNetworkSelector.IsTunOrVpnAdapter(
            NetworkInterfaceType.Tunnel, name, description));
    }

    [Fact]
    public void ProcessInstanceCounter_TryExtractBrowserProfileDirectory_HandlesCommandLineEscaping()
    {
        string? extracted = ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
            "--no-first-run --user-data-dir=\"C:\\profiles\\acct\\\\\"");
        Assert.Equal(@"C:\profiles\acct\", extracted);

        string? escapedQuote = ProcessInstanceCounter.TryExtractBrowserProfileDirectory(
            "--foo=\"bar\\\"baz\" --user-data-dir=\"C:\\profiles\\work\"");
        Assert.Equal(@"C:\profiles\work", escapedQuote);
    }
}
