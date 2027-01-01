using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public enum XrayConfigSchemaMode
{
    ModernFlat,    // Xray-core >= 26.12.0 (flat settings + settings.multiplex with xudpMaxInnerConns)
    FlatLegacyMux, // Xray-core 25.9.15 .. 26.11.x (flat settings + top-level outbound.mux)
    LegacyNested   // Xray-core < 25.9.15 (nested vnext/servers + top-level outbound.mux)
}

public sealed record XrayInboundMapping(
    int LocalPort,
    string InboundTag,
    string OutboundTag,
    ProxyProfile Proxy,
    IReadOnlyList<ProxyProfile>? UpstreamHops = null);

/// <summary>
/// Builds minimal, in-memory Xray-core JSON configurations for VLESS / Trojan / VMess / Shadowsocks outbounds
/// with optional dialerProxy chaining into AppProxy's physical-NIC direct SOCKS5 listener.
/// </summary>
public static class XrayConfigBuilder
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver()
    };

    public static string BuildSingleProxyConfigJson(
        int localSocksPort,
        string socksUser,
        string socksPass,
        ProxyProfile proxy,
        int? physicalDialerPort = null,
        string? physicalDialerUser = null,
        string? physicalDialerPass = null,
        bool enableUdp = false,
        XrayConfigSchemaMode schemaMode = XrayConfigSchemaMode.ModernFlat)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        string outboundTag = proxy.Protocol switch
        {
            ProxyProtocol.Vless => "vless-out-0",
            ProxyProtocol.Trojan => "trojan-out-0",
            ProxyProtocol.Vmess => "vmess-out-0",
            ProxyProtocol.Shadowsocks => "ss-out-0",
            _ => "xray-out-0"
        };
        var mapping = new XrayInboundMapping(localSocksPort, "socks-in-0", outboundTag, proxy);
        return BuildMultiProxyConfigJson(
            [mapping],
            socksUser,
            socksPass,
            physicalDialerPort,
            physicalDialerUser,
            physicalDialerPass,
            enableUdp: enableUdp,
            schemaMode: schemaMode);
    }

    public static string BuildMultiProxyConfigJson(
        IReadOnlyList<XrayInboundMapping> mappings,
        string socksUser,
        string socksPass,
        int? physicalDialerPort = null,
        string? physicalDialerUser = null,
        string? physicalDialerPass = null,
        bool enableUdp = false,
        XrayConfigSchemaMode schemaMode = XrayConfigSchemaMode.ModernFlat)
    {
        ArgumentNullException.ThrowIfNull(mappings);
        if (mappings.Count == 0)
        {
            throw new ArgumentException("At least one Xray inbound mapping is required.", nameof(mappings));
        }

        var inbounds = new JsonArray();
        var outbounds = new JsonArray();
        var rules = new JsonArray();
        const string physicalDialerTag = "physical-direct";
        bool usePhysicalDialer = physicalDialerPort is > 0;

        foreach (XrayInboundMapping m in mappings)
        {
            inbounds.Add(BuildSocksInbound(m.LocalPort, m.InboundTag, socksUser, socksPass, enableUdp));

            string? leafDialerTag = usePhysicalDialer ? physicalDialerTag : null;
            if (m.UpstreamHops is { Count: > 0 } hops)
            {
                for (int hopIdx = 0; hopIdx < hops.Count; hopIdx++)
                {
                    ProxyProfile hop = hops[hopIdx];
                    string hopTag = $"{m.OutboundTag}-hop-{hopIdx}";
                    if (hop.RequiresXrayCore)
                    {
                        outbounds.Add(BuildOutbound(hopTag, hop, leafDialerTag, enableUdp: false, schemaMode));
                    }
                    else
                    {
                        outbounds.Add(BuildNativeDialerOutbound(hopTag, hop, leafDialerTag, schemaMode));
                    }
                    leafDialerTag = hopTag;
                }
            }

            outbounds.Add(m.Proxy.RequiresXrayCore
                ? BuildOutbound(m.OutboundTag, m.Proxy, leafDialerTag, enableUdp, schemaMode)
                : BuildNativeDialerOutbound(m.OutboundTag, m.Proxy, leafDialerTag, schemaMode));
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["inboundTag"] = new JsonArray(m.InboundTag),
                ["outboundTag"] = m.OutboundTag
            });
        }

        if (usePhysicalDialer)
        {
            outbounds.Add(BuildPhysicalDialerOutbound(
                physicalDialerTag,
                physicalDialerPort!.Value,
                physicalDialerUser,
                physicalDialerPass,
                schemaMode));
        }

        outbounds.Add(new JsonObject
        {
            ["tag"] = "direct",
            ["protocol"] = "freedom"
        });

        var root = new JsonObject
        {
            ["log"] = new JsonObject
            {
                ["loglevel"] = "warning"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = "AsIs",
                ["rules"] = rules
            }
        };

        return root.ToJsonString(JsonOptions);
    }

    private static JsonObject BuildSocksInbound(int port, string tag, string user, string pass, bool enableUdp)
    {
        var settings = new JsonObject
        {
            ["udp"] = enableUdp
        };
        if (enableUdp)
        {
            settings["ip"] = "127.0.0.1";
        }

        if (!string.IsNullOrEmpty(user))
        {
            settings["auth"] = "password";
            settings["accounts"] = new JsonArray
            {
                new JsonObject
                {
                    ["user"] = user,
                    ["pass"] = pass ?? string.Empty
                }
            };
        }
        else
        {
            settings["auth"] = "noauth";
        }

        return new JsonObject
        {
            ["tag"] = tag,
            ["listen"] = "127.0.0.1",
            ["port"] = port,
            ["protocol"] = "socks",
            ["settings"] = settings
        };
    }

    private static JsonObject BuildOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        bool enableUdp,
        XrayConfigSchemaMode schemaMode) =>
        proxy.Protocol switch
        {
            ProxyProtocol.Vless => BuildVlessOutbound(tag, proxy, dialerProxyTag, enableUdp, schemaMode),
            ProxyProtocol.Trojan => BuildTrojanOutbound(tag, proxy, dialerProxyTag, schemaMode),
            ProxyProtocol.Vmess => BuildVmessOutbound(tag, proxy, dialerProxyTag, schemaMode),
            ProxyProtocol.Shadowsocks => BuildShadowsocksOutbound(tag, proxy, dialerProxyTag, schemaMode),
            _ => throw new InvalidOperationException($"Proxy '{proxy.Name}' ({proxy.Protocol}) does not use Xray-core.")
        };

    private static JsonObject BuildVlessOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        bool enableUdp,
        XrayConfigSchemaMode schemaMode)
    {
        if (proxy.Protocol != ProxyProtocol.Vless || proxy.Vless is null)
        {
            throw new InvalidOperationException($"Proxy '{proxy.Name}' is not a valid VLESS profile.");
        }

        VlessSettings v = proxy.Vless;
        if (!v.Validate(out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        string uuid = v.Uuid.Trim();
        string encryption = string.IsNullOrWhiteSpace(v.Encryption) ? "none" : v.Encryption.Trim();
        string? flow = string.IsNullOrWhiteSpace(v.Flow) ? null : v.Flow.Trim();

        JsonObject streamSettings = BuildStreamSettings(
            proxy.Host,
            v.NormalizedNetwork,
            v.NormalizedSecurity,
            v.Sni,
            v.Fingerprint,
            v.PublicKey,
            v.ShortId,
            v.SpiderX,
            v.Alpn,
            v.AllowInsecure,
            v.Path,
            v.HostHeader,
            v.ServiceName,
            v.Mode,
            v.HeaderType,
            dialerProxyTag);

        JsonObject settings;
        if (schemaMode == XrayConfigSchemaMode.LegacyNested)
        {
            var userObj = new JsonObject
            {
                ["id"] = uuid,
                ["encryption"] = encryption
            };
            if (flow is not null)
            {
                userObj["flow"] = flow;
            }
            settings = new JsonObject
            {
                ["vnext"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["address"] = proxy.Host.Trim(),
                        ["port"] = proxy.Port,
                        ["users"] = new JsonArray { userObj }
                    }
                }
            };
        }
        else
        {
            settings = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port,
                ["id"] = uuid,
                ["encryption"] = encryption
            };
            if (flow is not null)
            {
                settings["flow"] = flow;
            }
            if (enableUdp && schemaMode == XrayConfigSchemaMode.ModernFlat)
            {
                // Omit maxInnerConns to keep XUDP-only multiplexing without violating Xray 26.12+ validation.
                settings["multiplex"] = new JsonObject
                {
                    ["xudpMaxInnerConns"] = 16,
                    ["xudpProxyUDP443"] = "allow"
                };
            }
        }

        var outbound = new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = "vless",
            ["settings"] = settings,
            ["streamSettings"] = streamSettings
        };

        if (enableUdp && schemaMode != XrayConfigSchemaMode.ModernFlat)
        {
            outbound["mux"] = new JsonObject
            {
                ["enabled"] = true,
                ["concurrency"] = -1,
                ["xudpConcurrency"] = 16,
                ["xudpProxyUDP443"] = "allow"
            };
        }

        return outbound;
    }

    private static JsonObject BuildTrojanOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        XrayConfigSchemaMode schemaMode)
    {
        if (proxy.Protocol != ProxyProtocol.Trojan || proxy.Trojan is null)
        {
            throw new InvalidOperationException($"Proxy '{proxy.Name}' is not a valid Trojan profile.");
        }

        TrojanSettings t = proxy.Trojan;
        if (!t.Validate(out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        JsonObject settings;
        if (schemaMode == XrayConfigSchemaMode.LegacyNested)
        {
            var serverObj = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port,
                ["password"] = t.Password
            };
            if (!string.IsNullOrWhiteSpace(t.Flow))
            {
                serverObj["flow"] = t.Flow.Trim();
            }
            settings = new JsonObject
            {
                ["servers"] = new JsonArray { serverObj }
            };
        }
        else
        {
            settings = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port,
                ["password"] = t.Password
            };
            if (schemaMode == XrayConfigSchemaMode.FlatLegacyMux && !string.IsNullOrWhiteSpace(t.Flow))
            {
                settings["flow"] = t.Flow.Trim();
            }
        }

        JsonObject streamSettings = BuildStreamSettings(
            proxy.Host,
            t.NormalizedNetwork,
            t.NormalizedSecurity,
            t.Sni,
            t.Fingerprint,
            t.PublicKey,
            t.ShortId,
            t.SpiderX,
            t.Alpn,
            t.AllowInsecure,
            t.Path,
            t.HostHeader,
            t.ServiceName,
            t.Mode,
            t.HeaderType,
            dialerProxyTag);

        return new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = "trojan",
            ["settings"] = settings,
            ["streamSettings"] = streamSettings
        };
    }

    private static JsonObject BuildVmessOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        XrayConfigSchemaMode schemaMode)
    {
        if (proxy.Protocol != ProxyProtocol.Vmess || proxy.Vmess is null)
        {
            throw new InvalidOperationException($"Proxy '{proxy.Name}' is not a valid VMess profile.");
        }

        VmessSettings v = proxy.Vmess;
        if (!v.Validate(out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        JsonObject settings;
        if (schemaMode == XrayConfigSchemaMode.LegacyNested)
        {
            var userObj = new JsonObject
            {
                ["id"] = v.Uuid.Trim(),
                ["alterId"] = v.AlterId,
                ["security"] = v.NormalizedCipher
            };
            settings = new JsonObject
            {
                ["vnext"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["address"] = proxy.Host.Trim(),
                        ["port"] = proxy.Port,
                        ["users"] = new JsonArray { userObj }
                    }
                }
            };
        }
        else
        {
            settings = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port,
                ["id"] = v.Uuid.Trim(),
                ["security"] = v.NormalizedCipher
            };
        }

        JsonObject streamSettings = BuildStreamSettings(
            proxy.Host,
            v.NormalizedNetwork,
            v.NormalizedSecurity,
            v.Sni,
            v.Fingerprint,
            publicKey: string.Empty,
            shortId: string.Empty,
            spiderX: string.Empty,
            v.Alpn,
            v.AllowInsecure,
            v.Path,
            v.HostHeader,
            v.ServiceName,
            v.Mode,
            v.HeaderType,
            dialerProxyTag);

        return new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = "vmess",
            ["settings"] = settings,
            ["streamSettings"] = streamSettings
        };
    }

    private static JsonObject BuildShadowsocksOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        XrayConfigSchemaMode schemaMode)
    {
        if (proxy.Protocol != ProxyProtocol.Shadowsocks || proxy.Shadowsocks is null)
        {
            throw new InvalidOperationException($"Proxy '{proxy.Name}' is not a valid Shadowsocks profile.");
        }

        ShadowsocksSettings s = proxy.Shadowsocks;
        if (!s.Validate(out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        var entryObj = new JsonObject
        {
            ["address"] = proxy.Host.Trim(),
            ["port"] = proxy.Port,
            ["method"] = s.NormalizedMethod,
            ["password"] = s.Password
        };
        if (s.Uot)
        {
            entryObj["uot"] = true;
            entryObj["UoTVersion"] = s.UotVersion > 0 ? s.UotVersion : 2;
        }

        JsonObject settings = schemaMode == XrayConfigSchemaMode.LegacyNested
            ? new JsonObject { ["servers"] = new JsonArray { entryObj } }
            : entryObj;

        var outbound = new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = "shadowsocks",
            ["settings"] = settings
        };

        if (!string.IsNullOrWhiteSpace(dialerProxyTag))
        {
            outbound["streamSettings"] = new JsonObject
            {
                ["sockopt"] = new JsonObject
                {
                    ["dialerProxy"] = dialerProxyTag
                }
            };
        }

        return outbound;
    }

    private static JsonObject BuildStreamSettings(
        string proxyHost,
        string network,
        string security,
        string sni,
        string fingerprint,
        string publicKey,
        string shortId,
        string spiderX,
        string alpn,
        bool allowInsecure,
        string path,
        string hostHeader,
        string serviceName,
        string mode,
        string headerType,
        string? dialerProxyTag)
    {
        var streamSettings = new JsonObject
        {
            ["network"] = network,
            ["security"] = security
        };

        if (security == "reality")
        {
            streamSettings["realitySettings"] = new JsonObject
            {
                ["show"] = false,
                ["fingerprint"] = string.IsNullOrWhiteSpace(fingerprint) ? "chrome" : fingerprint.Trim(),
                ["serverName"] = sni.Trim(),
                ["publicKey"] = publicKey.Trim(),
                ["shortId"] = shortId.Trim(),
                ["spiderX"] = string.IsNullOrEmpty(spiderX) ? string.Empty : spiderX.Trim()
            };
        }
        else if (security == "tls")
        {
            var tlsObj = new JsonObject();
            if (allowInsecure)
            {
                tlsObj["allowInsecure"] = true;
            }
            if (!string.IsNullOrWhiteSpace(sni))
            {
                tlsObj["serverName"] = sni.Trim();
            }
            else if (!string.IsNullOrWhiteSpace(proxyHost))
            {
                tlsObj["serverName"] = proxyHost.Trim();
            }
            if (!string.IsNullOrWhiteSpace(fingerprint))
            {
                tlsObj["fingerprint"] = fingerprint.Trim();
            }
            if (!string.IsNullOrWhiteSpace(alpn))
            {
                var alpnArray = new JsonArray();
                foreach (string item in alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    alpnArray.Add(item);
                }
                if (alpnArray.Count > 0)
                {
                    tlsObj["alpn"] = alpnArray;
                }
            }
            streamSettings["tlsSettings"] = tlsObj;
        }

        ApplyTransportSettings(streamSettings, network, path, hostHeader, serviceName, mode, headerType);

        if (!string.IsNullOrWhiteSpace(dialerProxyTag))
        {
            streamSettings["sockopt"] = new JsonObject
            {
                ["dialerProxy"] = dialerProxyTag
            };
        }

        return streamSettings;
    }

    private static void ApplyTransportSettings(
        JsonObject streamSettings,
        string network,
        string path,
        string hostHeader,
        string serviceName,
        string mode,
        string headerType)
    {
        switch (network)
        {
            case "ws":
            {
                var wsObj = new JsonObject();
                if (!string.IsNullOrWhiteSpace(path))
                {
                    wsObj["path"] = path.Trim();
                }
                if (!string.IsNullOrWhiteSpace(hostHeader))
                {
                    wsObj["host"] = hostHeader.Trim();
                }
                streamSettings["wsSettings"] = wsObj;
                break;
            }
            case "grpc":
            {
                var grpcObj = new JsonObject();
                if (!string.IsNullOrWhiteSpace(serviceName))
                {
                    grpcObj["serviceName"] = serviceName.Trim();
                }
                if (string.Equals(mode?.Trim(), "multi", StringComparison.OrdinalIgnoreCase))
                {
                    grpcObj["multiMode"] = true;
                }
                streamSettings["grpcSettings"] = grpcObj;
                break;
            }
            case "httpupgrade":
            {
                var huObj = new JsonObject();
                if (!string.IsNullOrWhiteSpace(path))
                {
                    huObj["path"] = path.Trim();
                }
                if (!string.IsNullOrWhiteSpace(hostHeader))
                {
                    huObj["host"] = hostHeader.Trim();
                }
                streamSettings["httpupgradeSettings"] = huObj;
                break;
            }
            case "xhttp":
            case "splithttp":
            {
                var xhttpObj = new JsonObject();
                if (!string.IsNullOrWhiteSpace(path))
                {
                    xhttpObj["path"] = path.Trim();
                }
                if (!string.IsNullOrWhiteSpace(hostHeader))
                {
                    xhttpObj["host"] = hostHeader.Trim();
                }
                if (!string.IsNullOrWhiteSpace(mode))
                {
                    xhttpObj["mode"] = mode.Trim();
                }
                streamSettings["xhttpSettings"] = xhttpObj;
                break;
            }
            case "h2":
            case "http":
            {
                var httpObj = new JsonObject();
                if (!string.IsNullOrWhiteSpace(path))
                {
                    httpObj["path"] = path.Trim();
                }
                if (!string.IsNullOrWhiteSpace(hostHeader))
                {
                    var hostArray = new JsonArray();
                    foreach (string item in hostHeader.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        hostArray.Add(item);
                    }
                    if (hostArray.Count > 0)
                    {
                        httpObj["host"] = hostArray;
                    }
                }
                streamSettings["httpSettings"] = httpObj;
                break;
            }
            case "tcp":
            case "raw":
            {
                if (string.Equals(headerType?.Trim(), "http", StringComparison.OrdinalIgnoreCase))
                {
                    var headerReq = new JsonObject();
                    if (!string.IsNullOrWhiteSpace(path))
                    {
                        headerReq["path"] = new JsonArray(path.Trim());
                    }
                    if (!string.IsNullOrWhiteSpace(hostHeader))
                    {
                        headerReq["headers"] = new JsonObject
                        {
                            ["Host"] = new JsonArray(hostHeader.Trim())
                        };
                    }
                    streamSettings["tcpSettings"] = new JsonObject
                    {
                        ["header"] = new JsonObject
                        {
                            ["type"] = "http",
                            ["request"] = headerReq
                        }
                    };
                }
                break;
            }
        }
    }

    private static JsonObject BuildNativeDialerOutbound(
        string tag,
        ProxyProfile proxy,
        string? dialerProxyTag,
        XrayConfigSchemaMode schemaMode)
    {
        JsonObject settings;
        if (schemaMode == XrayConfigSchemaMode.LegacyNested)
        {
            var serverObj = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port
            };
            if (!string.IsNullOrEmpty(proxy.Username))
            {
                serverObj["users"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["user"] = proxy.Username,
                        ["pass"] = proxy.Password ?? string.Empty
                    }
                };
            }
            settings = new JsonObject
            {
                ["servers"] = new JsonArray { serverObj }
            };
        }
        else
        {
            settings = new JsonObject
            {
                ["address"] = proxy.Host.Trim(),
                ["port"] = proxy.Port
            };
            if (!string.IsNullOrEmpty(proxy.Username))
            {
                settings["user"] = proxy.Username;
                settings["pass"] = proxy.Password ?? string.Empty;
            }
        }

        string xrayProto = proxy.Protocol == ProxyProtocol.Socks5 ? "socks" : "http";
        var outbound = new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = xrayProto,
            ["settings"] = settings
        };

        JsonObject? streamSettings = null;
        if (proxy.Protocol == ProxyProtocol.Https)
        {
            streamSettings = new JsonObject
            {
                ["network"] = "tcp",
                ["security"] = "tls",
                ["tlsSettings"] = new JsonObject
                {
                    ["serverName"] = proxy.Host.Trim()
                }
            };
        }

        if (!string.IsNullOrEmpty(dialerProxyTag))
        {
            streamSettings ??= new JsonObject
            {
                ["network"] = "tcp"
            };
            streamSettings["sockopt"] = new JsonObject
            {
                ["dialerProxy"] = dialerProxyTag
            };
        }

        if (streamSettings is not null)
        {
            outbound["streamSettings"] = streamSettings;
        }

        return outbound;
    }

    private static JsonObject BuildPhysicalDialerOutbound(
        string tag,
        int port,
        string? user,
        string? pass,
        XrayConfigSchemaMode schemaMode)
    {
        JsonObject settings;
        if (schemaMode == XrayConfigSchemaMode.LegacyNested)
        {
            var serverObj = new JsonObject
            {
                ["address"] = "127.0.0.1",
                ["port"] = port
            };
            if (!string.IsNullOrEmpty(user))
            {
                serverObj["users"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["user"] = user,
                        ["pass"] = pass ?? string.Empty
                    }
                };
            }
            settings = new JsonObject
            {
                ["servers"] = new JsonArray { serverObj }
            };
        }
        else
        {
            settings = new JsonObject
            {
                ["address"] = "127.0.0.1",
                ["port"] = port
            };
            if (!string.IsNullOrEmpty(user))
            {
                settings["user"] = user;
                settings["pass"] = pass ?? string.Empty;
            }
        }

        return new JsonObject
        {
            ["tag"] = tag,
            ["protocol"] = "socks",
            ["settings"] = settings
        };
    }
}
