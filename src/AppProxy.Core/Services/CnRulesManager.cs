using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

public sealed record CnRuleSetData(
    IReadOnlyCollection<string> SuffixDomains,
    IReadOnlyCollection<string> ExactDomains,
    IReadOnlyList<string> Ipv4Cidrs,
    IReadOnlyList<string> Ipv6Cidrs,
    bool IsDownloaded,
    DateTime? LastWriteUtc);

public sealed record CnRulesStatus(
    bool IsUsingDownloadedRules,
    int DomainCount,
    int Ipv4CidrCount,
    int Ipv6CidrCount,
    DateTime? LastWriteUtc,
    string RulesDirectory);

public sealed record CnRulesDownloadProgress(
    string Stage,
    double Percent);

public sealed record CnRulesDownloadResult(
    int DomainCount,
    int Ipv4CidrCount,
    int Ipv6CidrCount,
    DateTime UpdatedUtc,
    string RulesDirectory);

/// <summary>
/// Manages built-in China mainland bypass baselines, local rule file persistence (data\rules\),
/// and proxy-capable online updates with strict redirect and SSRF validation.
/// </summary>
public static class CnRulesManager
{
    public const string DefaultDomainsUrl =
        "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt";
    public const string DefaultCnCidrUrl =
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt";

    private const long MaxRuleFileBytes = 16L * 1024 * 1024;
    private const int MaxRedirects = 5;
    private const int MaxCacheEntries = 16;

    private readonly record struct FileSignature(bool Exists, long Length, long LastWriteTicksUtc);
    private sealed record RulesCacheKey(string RulesDir, FileSignature Domains, FileSignature Ipv4, FileSignature Ipv6);

    private static readonly object RulesCacheLock = new();
    private static readonly Dictionary<string, (RulesCacheKey Key, CnRuleSetData Data)> RulesCache =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] BuiltInSuffixDomains =
    [
        "cn",
        "xn--fiqs8s",
        "xn--fiqz9s",
        // Baidu
        "baidu.com", "baidubce.com", "baidustatic.com", "bdimg.com", "bdstatic.com", "bcebos.com", "tieba.com",
        // Alibaba / Taobao / Alipay / Aliyun
        "alibaba.com", "alibabacloud.com", "alicdn.com", "alikunlun.com", "alipay.com", "alipayobjects.com",
        "aliyun.com", "aliyuncs.com", "aliyundrive.com", "alipan.com", "amap.com", "autonavi.com",
        "cainiao.com", "dingtalk.com", "ele.me", "fliggy.com", "mmstat.com", "taobao.com", "tbcache.com",
        "tmall.com", "uc.cn", "youku.com", "ykimg.com", "yuque.com",
        // Tencent / QQ / WeChat
        "gtimg.com", "idqqimg.com", "myqcloud.com", "qq.com", "qcloud.com", "qpic.cn", "qlogo.cn",
        "servicewechat.com", "tencent.com", "tencent-cloud.net", "tenpay.com", "wechat.com", "weixin.qq.com",
        "wx.qq.com", "weiyun.com", "weread.qq.com",
        // ByteDance / Douyin / Feishu
        "bytecdn.cn", "bytedance.com", "byteimg.com", "douyin.com", "douyinpic.com", "douyinvod.com",
        "feishu.cn", "feishu.net", "ixigua.com", "pstatp.com", "snssdk.com", "toutiao.com", "volces.com",
        "volccdn.com", "volcengine.com",
        // E-commerce / Travel / Local Life
        "12306.cn", "360buyimg.com", "ctrip.com", "dianping.com", "didiglobal.com", "didistatic.com",
        "jd.com", "jdcdn.com", "jcloudcs.com", "meituan.com", "meituan.net", "pinduoduo.com",
        "pddpic.com", "qunar.com", "sf-express.com", "suning.com", "trip.com", "vip.com", "yangkeduo.com",
        // Media / Social / Knowledge
        "acfun.cn", "b23.tv", "biliapi.com", "biliapi.net", "bilibili.com", "biligame.com", "bilivideo.com",
        "bilivideo.cn", "douban.com", "doubanio.com", "douyu.com", "douyucdn.cn", "hdslb.com", "huya.com",
        "iqiyi.com", "iqiyipic.com", "kuaishou.com", "kugou.com", "kwai.net", "kuwo.cn", "mgtv.com",
        "sina.com", "sinaimg.cn", "sohu.com", "weibo.com", "weibocdn.com", "xhslink.com", "xiaohongshu.com",
        "xhscdn.com", "ximalaya.com", "xmcdn.com", "zhihu.com", "zhimg.com",
        // Tech / Dev / Productivity / AI
        "126.com", "126.net", "163.com", "163yun.com", "360.cn", "csdn.net", "csdnimg.cn", "deepseek.com",
        "gitee.com", "gitee.io", "huawei.com", "huaweicloud.com", "hicloud.com", "cnblogs.com", "juejin.cn",
        "kdocs.cn", "kimi.moonshot.cn", "moonshot.cn", "mi.com", "miui.com", "xiaomi.com", "xiaomi.net",
        "netease.com", "oschina.net", "qiniu.com", "qiniucdn.com", "qihoo.net", "sogou.com", "wps.cn",
        "wps.com", "wpscdn.cn", "ydstatic.com", "youdao.com", "zhipin.com", "lagou.com",
        // Banks & Telecom
        "abchina.com", "bankcomm.com", "boc.cn", "ccb.com", "cmbchina.com", "icbc.com.cn", "unionpay.com",
        "10010.com", "10086.cn", "189.cn",
        // Major CN CDNs / Mirrors
        "apple.com.cn", "cdn-apple.com.cn", "icloud.com.cn", "lanzou.com", "lanzoui.com", "lanzoux.com",
        "mirrors.tuna.tsinghua.edu.cn", "mirrors.ustc.edu.cn", "msn.cn", "bing.com.cn", "microsoft.com.cn",
        "steamcontent.com", "wscloudcdn.com", "ksyun.com", "upyun.com"
    ];

    private static readonly string[] BuiltInIpv4Cidrs =
    [
        "1.0.1.0/24",
        "1.0.2.0/23",
        "1.0.8.0/21",
        "1.0.32.0/19",
        "1.1.0.0/24",
        "1.1.2.0/23",
        "1.1.4.0/22",
        "1.1.8.0/24",
        "1.2.0.0/23",
        "1.2.4.0/22",
        "1.2.8.0/24",
        "1.4.0.0/22",
        "1.4.4.0/22",
        "1.4.8.0/21",
        "1.12.0.0/14",
        "39.96.0.0/13",
        "47.92.0.0/14",
        "47.96.0.0/12",
        "101.200.0.0/16",
        "106.12.0.0/15",
        "110.242.68.0/24",
        "114.114.114.0/24",
        "114.114.115.0/24",
        "115.28.0.0/15",
        "116.62.0.0/16",
        "118.31.0.0/16",
        "119.29.29.0/24",
        "120.24.0.0/14",
        "120.55.0.0/16",
        "120.76.0.0/14",
        "121.40.0.0/14",
        "123.56.0.0/15",
        "139.196.0.0/15",
        "180.76.76.0/24",
        "223.5.5.0/24",
        "223.6.6.0/24"
    ];

    private static readonly string[] BuiltInIpv6Cidrs =
    [
        "2400:3200::/32",
        "2402:4e00::/32",
        "2408:8000::/20",
        "2409:8000::/20",
        "240e::/20"
    ];

    public static CnRuleSetData GetBuiltInBaseline() => new(
        BuiltInSuffixDomains,
        Array.Empty<string>(),
        BuiltInIpv4Cidrs,
        BuiltInIpv6Cidrs,
        IsDownloaded: false,
        LastWriteUtc: null);

    public static (HashSet<string> SuffixDomains, HashSet<string> ExactDomains) ParseDomainRules(string content)
    {
        var suffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var exacts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(content))
        {
            return (suffixes, exacts);
        }

        foreach (string rawLine in content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx].Trim();
            }
            if (line.Length == 0) continue;

            // Skip regex or attribute-only lines from community lists (e.g. regexp:..., @ads)
            if (line.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // Strip optional trailing attributes like " @cn"
            int wsIdx = line.IndexOfAny([' ', '\t']);
            if (wsIdx > 0)
            {
                line = line[..wsIdx].Trim();
            }
            if (line.Length == 0) continue;

            bool isExact = false;
            if (line.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
            {
                isExact = true;
                line = line[5..].Trim();
            }
            else if (line.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            {
                line = line[7..].Trim();
            }
            else if (line.StartsWith("+.", StringComparison.Ordinal))
            {
                line = line[2..].Trim();
            }
            else if (line.StartsWith('.'))
            {
                line = line[1..].Trim();
            }

            line = line.TrimEnd('.').ToLowerInvariant();
            if (line.Length == 0 || line.Contains(':') || line.Contains('/') || line.Contains('*') || line.Contains(".."))
            {
                continue;
            }

            if (isExact)
            {
                exacts.Add(line);
            }
            else
            {
                suffixes.Add(line);
            }
        }

        return (suffixes, exacts);
    }

    public static (List<string> Ipv4Cidrs, List<string> Ipv6Cidrs) ParseIpCidrs(string content)
    {
        var v4 = new List<string>();
        var v6 = new List<string>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return (v4, v6);
        }

        foreach (string rawLine in content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx].Trim();
            }
            if (line.Length == 0) continue;

            int slashIdx = line.IndexOf('/');
            if (slashIdx <= 0 || line.IndexOf('/', slashIdx + 1) >= 0) continue;

            string ipPart = line[..slashIdx];
            string prefixPart = line[(slashIdx + 1)..];
            if (!IPAddress.TryParse(ipPart, out IPAddress? ip) || !int.TryParse(prefixPart, out int prefix))
            {
                continue;
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork && prefix is >= 0 and <= 32)
            {
                v4.Add($"{ip}/{prefix}");
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && prefix is >= 0 and <= 128)
            {
                v6.Add($"{ip}/{prefix}");
            }
        }

        return (v4, v6);
    }

    public static CnRuleSetData LoadEffectiveRules(string? baseDir = null)
    {
        string rulesDir = AppPaths.GetRulesDirectory(baseDir);
        string cacheKeyDir = NormalizeCacheDir(rulesDir);
        string domainsPath = AppPaths.GetCnDomainsFilePath(baseDir);
        string ipv4Path = AppPaths.GetCnIpv4FilePath(baseDir);
        string ipv6Path = AppPaths.GetCnIpv6FilePath(baseDir);

        var key = new RulesCacheKey(
            cacheKeyDir,
            GetFileSignature(domainsPath),
            GetFileSignature(ipv4Path),
            GetFileSignature(ipv6Path));

        lock (RulesCacheLock)
        {
            if (RulesCache.TryGetValue(cacheKeyDir, out var cached) && cached.Key == key)
            {
                return cached.Data;
            }
        }

        HashSet<string>? downloadedSuffixes = null;
        HashSet<string>? downloadedExacts = null;
        List<string>? downloadedV4 = null;
        List<string>? downloadedV6 = null;
        DateTime? latestWriteUtc = null;

        try
        {
            if (key.Domains.Exists)
            {
                string content = File.ReadAllText(domainsPath, Encoding.UTF8);
                var (s, e) = ParseDomainRules(content);
                if (s.Count + e.Count > 0)
                {
                    s.Add("cn");
                    downloadedSuffixes = s;
                    downloadedExacts = e;
                    latestWriteUtc = MaxUtc(latestWriteUtc, new DateTime(key.Domains.LastWriteTicksUtc, DateTimeKind.Utc));
                }
            }

            if (key.Ipv4.Exists)
            {
                string content = File.ReadAllText(ipv4Path, Encoding.UTF8);
                var (v4, _) = ParseIpCidrs(content);
                if (v4.Count > 0)
                {
                    downloadedV4 = v4;
                    latestWriteUtc = MaxUtc(latestWriteUtc, new DateTime(key.Ipv4.LastWriteTicksUtc, DateTimeKind.Utc));
                }
            }

            if (key.Ipv6.Exists)
            {
                string content = File.ReadAllText(ipv6Path, Encoding.UTF8);
                var (_, v6) = ParseIpCidrs(content);
                if (v6.Count > 0)
                {
                    downloadedV6 = v6;
                    latestWriteUtc = MaxUtc(latestWriteUtc, new DateTime(key.Ipv6.LastWriteTicksUtc, DateTimeKind.Utc));
                }
            }
        }
        catch
        {
            // Fall back cleanly to built-in baseline if local rule files are unreadable.
        }

        bool isDownloaded = downloadedSuffixes is not null || downloadedV4 is not null || downloadedV6 is not null;
        var result = new CnRuleSetData(
            downloadedSuffixes is not null ? downloadedSuffixes : BuiltInSuffixDomains,
            downloadedExacts is not null ? downloadedExacts : Array.Empty<string>(),
            downloadedV4 is not null ? downloadedV4 : BuiltInIpv4Cidrs,
            downloadedV6 is not null ? downloadedV6 : BuiltInIpv6Cidrs,
            isDownloaded,
            latestWriteUtc);

        lock (RulesCacheLock)
        {
            if (RulesCache.Count >= MaxCacheEntries && !RulesCache.ContainsKey(cacheKeyDir))
            {
                RulesCache.Clear();
            }
            RulesCache[cacheKeyDir] = (key, result);
        }

        return result;
    }

    internal static void ClearCache()
    {
        lock (RulesCacheLock)
        {
            RulesCache.Clear();
        }
    }

    private static string NormalizeCacheDir(string rulesDir)
    {
        try
        {
            return Path.GetFullPath(rulesDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch
        {
            return rulesDir;
        }
    }

    private static FileSignature GetFileSignature(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return default;
            }
            return new FileSignature(true, info.Length, info.LastWriteTimeUtc.Ticks);
        }
        catch
        {
            return default;
        }
    }

    public static CnRulesStatus GetStatus(string? baseDir = null)
    {
        CnRuleSetData data = LoadEffectiveRules(baseDir);
        return new CnRulesStatus(
            data.IsDownloaded,
            data.SuffixDomains.Count + data.ExactDomains.Count,
            data.Ipv4Cidrs.Count,
            data.Ipv6Cidrs.Count,
            data.LastWriteUtc,
            AppPaths.GetRulesDirectory(baseDir));
    }

    public static Task<CnRulesDownloadResult> DownloadRulesAsync(
        string? baseDir = null,
        IProgress<CnRulesDownloadProgress>? progress = null,
        CancellationToken ct = default,
        ProxyProfile? downloadProxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null) =>
        DownloadFromUrlsAsync(
            DefaultDomainsUrl,
            DefaultCnCidrUrl,
            baseDir,
            progress,
            ct,
            downloadProxy,
            bypassGlobalTun,
            preferredOutboundInterface,
            existingXrayCorePath);

    internal static async Task<CnRulesDownloadResult> DownloadFromUrlsAsync(
        string domainsUrl,
        string cidrUrl,
        string? baseDir = null,
        IProgress<CnRulesDownloadProgress>? progress = null,
        CancellationToken ct = default,
        ProxyProfile? downloadProxy = null,
        bool bypassGlobalTun = true,
        string? preferredOutboundInterface = null,
        string? existingXrayCorePath = null)
    {
        bool allowLoopback = IsLoopbackUrl(domainsUrl) && IsLoopbackUrl(cidrUrl);
        ValidateRuleUrl(domainsUrl, allowLoopback);
        ValidateRuleUrl(cidrUrl, allowLoopback);

        string rulesDir = AppPaths.GetRulesDirectory(baseDir);
        Directory.CreateDirectory(rulesDir);

        string viaProxyZh = downloadProxy is null ? string.Empty : $"通过代理「{downloadProxy.Name}」";
        string viaProxyEn = downloadProxy is null ? string.Empty : $" via \"{downloadProxy.Name}\"";

        XraySidecarSession? sidecar = null;
        HttpClient? http = null;
        try
        {
            ProxyProfile? transportProxy = downloadProxy;
            bool effectiveBypassTun = bypassGlobalTun;
            if (downloadProxy?.RequiresXrayCore == true)
            {
                string? existingXray = XrayCoreManager.ResolveXrayPath(existingXrayCorePath, baseDir);
                if (existingXray is null)
                {
                    throw new InvalidOperationException(AppLocalization.T(
                        "所选代理节点依赖 Xray-core，请先配置可用的 xray.exe 或改用 SOCKS5 / HTTP / HTTPS 节点或直连更新规则。",
                        "The selected proxy requires Xray-core. Configure xray.exe first or pick a SOCKS5 / HTTP / HTTPS node or Direct."));
                }

                sidecar = await XraySidecarSession.StartSingleAsync(
                    existingXray, downloadProxy, bypassGlobalTun, preferredOutboundInterface, ct);
                transportProxy = sidecar.PrimaryLocalSocksProfile;
                effectiveBypassTun = false;
            }

            http = transportProxy is not null
                ? XrayCoreManager.CreateProxyHttpClient(transportProxy, effectiveBypassTun, preferredOutboundInterface, allowAutoRedirect: false, useCookies: false)
                : allowLoopback
                    ? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
                    : XrayCoreManager.CreateDirectHttpClient(
                        bypassGlobalTun,
                        preferredOutboundInterface,
                        allowAutoRedirect: false,
                        useCookies: false,
                        ipValidator: ip => !ProxySubscriptionService.IsPrivateOrLoopbackAddress(ip));
            http.Timeout = TimeSpan.FromMinutes(2);
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AppProxy", "1.0"));

            progress?.Report(new CnRulesDownloadProgress(
                AppLocalization.T($"正在{viaProxyZh}下载国内域名规则...", $"Downloading CN domain rules{viaProxyEn}..."),
                15));
            string domainsRaw = await FetchBoundedTextWithRedirectsAsync(http, domainsUrl, allowLoopback, ct);
            var (suffixes, exacts) = ParseDomainRules(domainsRaw);
            if (suffixes.Count + exacts.Count == 0)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "下载的国内域名规则内容为空或格式无效。",
                    "Downloaded CN domain rules were empty or invalid."));
            }
            suffixes.Add("cn");

            progress?.Report(new CnRulesDownloadProgress(
                AppLocalization.T($"正在{viaProxyZh}下载国内 IP CIDR 规则...", $"Downloading CN IP CIDR rules{viaProxyEn}..."),
                55));
            string cidrRaw = await FetchBoundedTextWithRedirectsAsync(http, cidrUrl, allowLoopback, ct);
            var (ipv4Cidrs, ipv6Cidrs) = ParseIpCidrs(cidrRaw);
            if (ipv4Cidrs.Count + ipv6Cidrs.Count == 0)
            {
                throw new InvalidDataException(AppLocalization.T(
                    "下载的国内 IP CIDR 规则内容为空或格式无效。",
                    "Downloaded CN IP CIDR rules were empty or invalid."));
            }

            progress?.Report(new CnRulesDownloadProgress(
                AppLocalization.T("正在写入本地规则文件...", "Saving rule files locally..."),
                85));

            var domainLines = new List<string>(suffixes.Count + exacts.Count + 2)
            {
                "# AppProxy CN domain rules"
            };
            domainLines.AddRange(suffixes.OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            domainLines.AddRange(exacts.OrderBy(e => e, StringComparer.OrdinalIgnoreCase).Select(e => $"full:{e}"));

            WriteTextAtomic(AppPaths.GetCnDomainsFilePath(baseDir), string.Join('\n', domainLines) + "\n");
            string ipv4Path = AppPaths.GetCnIpv4FilePath(baseDir);
            if (ipv4Cidrs.Count > 0)
            {
                WriteTextAtomic(ipv4Path, "# AppProxy CN IPv4 CIDRs\n" + string.Join('\n', ipv4Cidrs) + "\n");
            }
            else if (File.Exists(ipv4Path))
            {
                try { File.Delete(ipv4Path); } catch { }
            }

            string ipv6Path = AppPaths.GetCnIpv6FilePath(baseDir);
            if (ipv6Cidrs.Count > 0)
            {
                WriteTextAtomic(ipv6Path, "# AppProxy CN IPv6 CIDRs\n" + string.Join('\n', ipv6Cidrs) + "\n");
            }
            else if (File.Exists(ipv6Path))
            {
                try { File.Delete(ipv6Path); } catch { }
            }

            lock (RulesCacheLock)
            {
                RulesCache.Remove(NormalizeCacheDir(rulesDir));
            }

            DateTime updatedUtc = DateTime.UtcNow;
            progress?.Report(new CnRulesDownloadProgress(
                AppLocalization.T("规则更新完成", "Rule update completed"),
                100));

            return new CnRulesDownloadResult(
                suffixes.Count + exacts.Count,
                ipv4Cidrs.Count,
                ipv6Cidrs.Count,
                updatedUtc,
                rulesDir);
        }
        finally
        {
            http?.Dispose();
            sidecar?.Dispose();
        }
    }

    private static async Task<string> FetchBoundedTextWithRedirectsAsync(
        HttpClient http,
        string initialUrl,
        bool allowLoopback,
        CancellationToken ct)
    {
        string currentUrl = initialUrl;
        for (int hop = 0; hop <= MaxRedirects; hop++)
        {
            using var resp = await http.GetAsync(currentUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            int code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                Uri? location = resp.Headers.Location;
                if (location is null)
                {
                    throw new InvalidDataException("Redirect response missing Location header.");
                }
                Uri resolved = location.IsAbsoluteUri ? location : new Uri(new Uri(currentUrl), location);
                ValidateRuleUrl(resolved.ToString(), allowLoopback);
                currentUrl = resolved.ToString();
                continue;
            }

            resp.EnsureSuccessStatusCode();
            long? contentLen = resp.Content.Headers.ContentLength;
            if (contentLen.HasValue && contentLen.Value > MaxRuleFileBytes)
            {
                throw new InvalidDataException(AppLocalization.T(
                    $"规则文件体积异常 ({contentLen.Value} bytes)，超出安全上限。",
                    $"Rule file size ({contentLen.Value} bytes) exceeds safety limit."));
            }

            await using Stream stream = await resp.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[32768];
            long total = 0;
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
                if (read <= 0) break;
                total += read;
                if (total > MaxRuleFileBytes)
                {
                    throw new InvalidDataException(AppLocalization.T(
                        "规则文件下载体积超出安全上限，已中止。",
                        "Rule file download exceeded safety limit and was aborted."));
                }
                ms.Write(buffer, 0, read);
            }
            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }

        throw new InvalidDataException("Too many redirects while downloading CN rules.");
    }

    private static void ValidateRuleUrl(string url, bool allowLoopback)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            throw new InvalidDataException($"Invalid rule URL: {url}");
        }

        if (allowLoopback && IsLoopbackHost(uri.Host) &&
            (string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(AppLocalization.T(
                $"规则更新仅允许 HTTPS 链接: {url}",
                $"Only HTTPS URLs are allowed for rule updates: {url}"));
        }

        if (ProxySubscriptionService.IsLoopbackOrPrivateHost(uri.Host))
        {
            throw new InvalidDataException(AppLocalization.T(
                $"拒绝从本地或内网地址下载规则: {uri.Host}",
                $"Refusing to download rules from local/private host: {uri.Host}"));
        }
    }

    private static bool IsLoopbackUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && IsLoopbackHost(uri.Host);

    private static bool IsLoopbackHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return IPAddress.TryParse(host, out IPAddress? ip) && IPAddress.IsLoopback(ip);
    }

    private static void WriteTextAtomic(string targetPath, string content)
    {
        string tempPath = $"{targetPath}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, targetPath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
        }
    }

    private static DateTime? MaxUtc(DateTime? a, DateTime b) =>
        !a.HasValue || b > a.Value ? b : a;
}
