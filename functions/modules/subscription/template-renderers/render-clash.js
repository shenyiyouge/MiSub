import yaml from 'js-yaml';
import { clashFix } from '../../../utils/format-utils.js';
import { normalizeUnifiedTemplateModel } from '../template-model.js';
import { DNS_PROXY_GROUP, resolveSafeDnsConfig } from '../safe-dns.js';
import { applyMihomoChainProxy } from '../mihomo-chain-proxy.js';
import { GEOX_URLS, pinRemoteRuleUrl } from '../builtin-rules-provider.js';
import { DEFAULT_SNIFFER_CONFIG } from '../sniffing-config.js';
import { normalizeWireGuardLocalAddresses } from '../../../utils/url-to-clash.js';

function mapGroupType(type) {
    const normalized = String(type || '')
        .trim()
        .toLowerCase();
    if (
        normalized === 'url-test' ||
        normalized === 'fallback' ||
        normalized === 'load-balance' ||
        normalized === 'select'
    ) {
        return normalized;
    }
    return 'select';
}

function filterAutoSelectMembers(group) {
    const type = mapGroupType(group.type);
    const members = Array.isArray(group.members) ? group.members.filter(Boolean) : [];
    if (!['url-test', 'fallback', 'load-balance'].includes(type)) {
        return members;
    }
    return members.filter(
        (member) =>
            !['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS'].includes(String(member).toUpperCase())
    );
}

const ACL4SSR_ROOT_PROVIDER_FILES = new Set([
    'apple',
    'banad',
    'baneasylist',
    'baneasylistchina',
    'baneasyprivacy',
    'banprogramad',
    'chinacompanyip',
    'chinadomain',
    'chinaip',
    'chinaipv6',
    'chinamedia',
    'download',
    'localareanetwork',
    'mjj',
    'proxylite',
    'proxygfwlist',
    'proxymedia',
    'unban',
]);

const ACL4SSR_IPCIDR_PROVIDER_FILES = new Set([
    'amazonip',
    'chinacompanyip',
    'chinaip',
    'chinaipv6',
    'netflixip',
]);

// ACL4SSR root list files that should stay as text providers because their YAML provider is missing
// or does not preserve the effective raw .list rule coverage.
const ACL4SSR_ROOT_LIST_ONLY_FILES = new Set([
    'localareanetwork',
    'banad',
    'banprogramad',
    'chinamedia',
    'proxymedia',
    'chinadomain',
    'download',
    'unban',
]);

function toClashRuleProviderUrl(sourceUrl) {
    if (!/^https?:\/\//i.test(String(sourceUrl || ''))) return sourceUrl;

    try {
        const url = new URL(sourceUrl);
        // 兼容已被 CDN 镜像重写过的地址（cdn.jsdelivr.net/gh/OWNER/REPO@REF/PATH）。
        // 若只认 raw.githubusercontent.com，镜像后的链接会跳过 .list -> .yaml 映射，
        // 导致规则源指向不存在的 provider 文件。
        const mirrorMatch =
            url.hostname === 'cdn.jsdelivr.net'
                ? url.pathname.match(/^\/gh\/([^/@]+)\/([^/@]+)@([^/]+)\/(.+)$/)
                : null;
        const pathParts = mirrorMatch
            ? [mirrorMatch[1], mirrorMatch[2], mirrorMatch[3], ...mirrorMatch[4].split('/')]
            : url.pathname.split('/').filter(Boolean);

        const isGithubRaw = /raw\.githubusercontent\.com$/i.test(url.hostname);
        if (!isGithubRaw && !mirrorMatch) return sourceUrl;

        const owner = pathParts[0] || '';
        const repo = pathParts[1] || '';
        if (owner.toLowerCase() !== 'acl4ssr' || repo.toLowerCase() !== 'acl4ssr') return sourceUrl;

        // 统一以「仓库内路径」为基准判断与改写，避免镜像前缀干扰
        const repoPath = '/' + pathParts.slice(3).join('/');
        if (!/\/Clash\/.*\.(list|txt)$/i.test(repoPath)) return sourceUrl;

        const fileName =
            repoPath
                .split('/')
                .pop()
                ?.replace(/\.(list|txt)$/i, '') || '';
        if (
            /\/Clash\/[^/]+\.(list|txt)$/i.test(repoPath) &&
            ACL4SSR_ROOT_LIST_ONLY_FILES.has(fileName.toLowerCase())
        ) {
            return sourceUrl;
        }

        let newPath;
        if (/\/Clash\/Ruleset\//i.test(repoPath)) {
            newPath = repoPath
                .replace(/\/Clash\/Ruleset\//i, '/Clash/Providers/Ruleset/')
                .replace(/\.(list|txt)$/i, '.yaml');
        } else if (ACL4SSR_ROOT_PROVIDER_FILES.has(fileName.toLowerCase())) {
            newPath = repoPath
                .replace(/\/Clash\//i, '/Clash/Providers/')
                .replace(/\.(list|txt)$/i, '.yaml');
        } else {
            newPath = repoPath
                .replace(/\/Clash\//i, '/Clash/Providers/Ruleset/')
                .replace(/\.(list|txt)$/i, '.yaml');
        }

        if (mirrorMatch) {
            return `https://cdn.jsdelivr.net/gh/${owner}/${repo}@${mirrorMatch[3]}${newPath}`;
        }
        return `https://raw.githubusercontent.com/${owner}/${repo}/${pathParts[2]}${newPath}`;
    } catch {
        return sourceUrl;
    }
}

function isMrsProviderUrl(providerUrl) {
    try {
        return /\.mrs$/i.test(new URL(providerUrl).pathname);
    } catch {
        return false;
    }
}

function getRuleProviderBehavior(providerUrl) {
    try {
        const pathname = new URL(providerUrl).pathname;
        // Mihomo 的 mrs 仅支持 domain / ipcidr，配 classical 会在运行期报
        // ErrInvalidFormat，因此按规则来源路径推断：geoip 走 ipcidr，其余走 domain。
        if (/\.mrs$/i.test(pathname)) {
            return /\/geoip\//i.test(pathname) ? 'ipcidr' : 'domain';
        }
        const fileName =
            pathname
                .split('/')
                .pop()
                ?.replace(/\.(yaml|yml|list|txt|conf)$/i, '') || '';
        if (ACL4SSR_IPCIDR_PROVIDER_FILES.has(fileName.toLowerCase())) return 'ipcidr';
    } catch {
        // ignore invalid provider url shapes and keep default behavior
    }
    return 'classical';
}

function mapRule(rule, ruleProviderMap) {
    const type = String(rule.type || '').toUpperCase();
    if (!type) return null;
    if (type === 'MATCH' || type === 'FINAL') return `MATCH,${rule.policy}`;
    if (type === 'GEOIP') return `GEOIP,${rule.value || 'CN'},${rule.policy}`;
    if (type === 'RULE-SET') {
        const providerName = ruleProviderMap.get(rule.value);
        return `RULE-SET,${providerName || rule.value},${rule.policy}`;
    }
    return `${type},${rule.value},${rule.policy}`;
}

// 策略组图标（Koolson/Qure 图库，经 fastly.jsdelivr.net 镜像）
// 仅为现有七个策略组配置默认图标，不改变其他自定义组。
const GROUP_ICONS = {
    '🚀 节点选择': 'Proxy.png',
    '🌐 国外服务': 'Final.png',
    '🔵 Google': 'Google_Search.png',
    '🟢 ChatGPT': 'ChatGPT.png',
    '♻️ 自动选择': 'Auto.png',
    '🎯 指定节点': 'Static.png',
    '🌐 DNS 出口': 'World_Map.png',
};

// 上述七组输出时去掉名称中的 emoji（图标仍按旧名解析）。
// 仅做精确整名映射：不全局删除 emoji，不改节点名，不改其他自定义组。
const GROUP_NAME_RENAMES = Object.freeze({
    '🚀 节点选择': '节点选择',
    '🌐 国外服务': '国外服务',
    '🔵 Google': 'Google',
    '🟢 ChatGPT': 'ChatGPT',
    '♻️ 自动选择': '自动选择',
    '🎯 指定节点': '指定节点',
    '🌐 DNS 出口': 'DNS 出口',
});

function buildEffectiveGroupRenames(outputGroups, proxies) {
    // 仅当旧名组确实出现在本轮输出、且新名不与节点名或其他组名冲突时才生效；
    // 同名节点（无对应组）的引用保持原样，避免悬空。
    const present = new Set(outputGroups.map((group) => String(group.name || '')));
    const taken = new Set([
        ...(Array.isArray(proxies) ? proxies : []).map((proxy) => String(proxy?.name ?? '')),
        ...[...present].filter((name) => !Object.hasOwn(GROUP_NAME_RENAMES, name)),
    ]);
    const renames = new Map();
    for (const [oldName, newName] of Object.entries(GROUP_NAME_RENAMES)) {
        if (!present.has(oldName) || taken.has(newName)) continue;
        renames.set(oldName, newName);
        taken.add(newName);
    }
    return renames;
}

function renameGroupName(name, renames) {
    const key = String(name || '');
    return renames.has(key) ? renames.get(key) : key;
}

// DNS 上游形如 https://8.8.8.8/dns-query#🌐 DNS 出口：仅重写 # 后精确匹配的策略组名
function renameDnsProxyRef(value, renames) {
    if (typeof value === 'string') {
        const index = value.lastIndexOf('#');
        if (index < 0) return value;
        return value.slice(0, index + 1) + renameGroupName(value.slice(index + 1), renames);
    }
    if (Array.isArray(value)) return value.map((item) => renameDnsProxyRef(item, renames));
    if (value && typeof value === 'object') {
        return Object.fromEntries(
            Object.entries(value).map(([key, item]) => [key, renameDnsProxyRef(item, renames)])
        );
    }
    return value;
}

function resolveGroupIcon(name) {
    const base = 'https://fastly.jsdelivr.net/gh/Koolson/Qure/IconSet/Color/';
    const key = String(name || '');
    return Object.hasOwn(GROUP_ICONS, key) ? base + GROUP_ICONS[key] : undefined;
}

// 节点名「精确去前缀 🌍」：仅匹配管线注入的 地球emoji+单个空格 前缀，
// 用户自带的国旗/emoji 节点名不受影响。
const NODE_GLOBE_PREFIX = /^\u{1F30D} /u;

// 用户授权的 DNS 出口隐藏规则：当输出中存在节点选择组时，
// 删除「🌐 DNS 出口」策略组，并把 DNS 上游的 # 策略引用改指节点选择；
// 节点选择组不存在时保持原样（DNS 出口组照常输出），保证通用模板可运行。
const DNS_EXIT_LEGACY = DNS_PROXY_GROUP;
const NODE_SELECT_GROUP = '节点选择';

// 计算节点「去 🌍 前缀」重命名，带碰撞保护：
// 1) 去前缀后的新名不得与其他节点（原名或本轮已重命名结果）重复；
// 2) 新名不得与策略组旧名/重命名后的新名冲突。
// 碰撞发生时该节点保持原名（引用随之保持不变），不产生悬空引用。
function buildNodeGlobeRenames(proxies, reservedNames) {
    const reserved = new Set(reservedNames || []);
    const remaining = new Set((Array.isArray(proxies) ? proxies : []).map((p) => String(p?.name ?? '')));
    const renames = new Map();
    for (const proxy of Array.isArray(proxies) ? proxies : []) {
        const name = String(proxy?.name ?? '');
        if (!NODE_GLOBE_PREFIX.test(name)) continue;
        const renamed = name.replace(NODE_GLOBE_PREFIX, '');
        if (!renamed) continue;
        remaining.delete(name);
        if (remaining.has(renamed) || reserved.has(renamed)) continue;
        remaining.add(renamed);
        reserved.add(renamed);
        renames.set(name, renamed);
    }
    return renames;
}

// 节点选择组存在时，把节点重命名并入策略引用映射，并把 DNS 出口的 # 引用改指节点选择。
// 返回 { renames, dropDnsExit }：dropDnsExit 为 true 时须把「🌐 DNS 出口」组从
// 输出组、其他组成员、规则目标中移除（DNS 引用则统一改指节点选择，不产生悬空）。
function mergeRefRenames(groupRenames, nodeRenames, outputGroupNames) {
    const merged = new Map(groupRenames);
    for (const [oldName, newName] of nodeRenames) {
        if (!merged.has(oldName)) merged.set(oldName, newName);
    }
    // 节点选择组存在：以旧组名逐个映射后判断（覆盖 legacy 组被去 emoji、或模板原生无 emoji 组两种情况）
    const nodeSelectPresent = outputGroupNames.some(
        (name) => renameGroupName(name, merged) === NODE_SELECT_GROUP
    );
    if (nodeSelectPresent) {
        merged.set(DNS_EXIT_LEGACY, NODE_SELECT_GROUP);
    }
    const dropDnsExit =
        nodeSelectPresent && outputGroupNames.includes(DNS_EXIT_LEGACY);
    return { merged, dropDnsExit };
}

export function renderClashFromTemplateModel(model, options = {}) {
    const { isChinaClient = false } = options;
    const normalizedModel = normalizeUnifiedTemplateModel(model);

    // 所有客户端都保留链式策略组；仅 Mihomo/Meta 展开节点级 dialer-proxy。
    if (Array.isArray(normalizedModel.extras?.chainProxy)) {
        applyMihomoChainProxy(normalizedModel, {
            enableDialerProxy: Boolean(normalizedModel.meta?.isMeta),
        });
    }

    const ruleProviders = {};
    const ruleProviderMap = new Map();
    let providerCounter = 0;

    normalizedModel.rules.forEach((rule) => {
        const type = String(rule.type || '').toUpperCase();
        if (type !== 'RULE-SET' || !rule.value || !/^https?:\/\//i.test(rule.value)) return;

        // 按请求方地理位置解析规则源下载链路（国内 gh-proxy 加速 / 国外直连）
        const providerUrl = pinRemoteRuleUrl(toClashRuleProviderUrl(rule.value), { isChinaClient });
        if (ruleProviderMap.has(providerUrl)) return;

        let nameHint = 'rs';
        try {
            const urlPath = new URL(providerUrl).pathname;
            const fileName =
                urlPath
                    .split('/')
                    .pop()
                    ?.replace(/\.(yaml|yml|list|txt|conf|mrs)$/i, '') || '';
            if (fileName) {
                nameHint = fileName.replace(/[^a-zA-Z0-9]/g, '_').toLowerCase();
            }
        } catch {
            // ignore invalid provider url shapes and keep fallback name
        }

        const providerName = `${nameHint}_${providerCounter++}`;
        ruleProviderMap.set(providerUrl, providerName);
        const usesTextList = /\.(list|txt)$/i.test(providerUrl);
        const usesMrs = isMrsProviderUrl(providerUrl);
        ruleProviders[providerName] = {
            type: 'http',
            behavior: getRuleProviderBehavior(providerUrl),
            url: providerUrl,
            path: `./ruleset/${providerName}.${usesTextList ? 'list' : usesMrs ? 'mrs' : 'yaml'}`,
            interval: 86400,
            ...(usesTextList ? { format: 'text' } : {}),
            ...(usesMrs ? { format: 'mrs' } : {}),
        };
    });

    // 本轮实际输出的策略组（空组不输出），据此生成本轮有效的重命名映射
    const outputGroups = normalizedModel.groups.filter(
        (group) =>
            (Array.isArray(group.members) && group.members.length > 0) ||
            (Array.isArray(group.filters) && group.filters.length > 0)
    );
    const groupRenames = buildEffectiveGroupRenames(outputGroups, normalizedModel.proxies);

    // 节点「精确去 🌍 前缀」重命名（碰撞保护：不与其他节点/策略组名冲突才生效）
    const groupOldNames = outputGroups.map((group) => String(group.name || ''));
    const nodeRenames = buildNodeGlobeRenames(normalizedModel.proxies, [
        ...groupOldNames,
        ...groupOldNames.map((name) => renameGroupName(name, groupRenames)),
    ]);
    // 合并后的统一引用映射 + DNS 出口隐藏判定
    const { merged, dropDnsExit } = mergeRefRenames(groupRenames, nodeRenames, groupOldNames);
    // 节点选择组存在时隐藏「🌐 DNS 出口」组；其 DNS # 引用改指节点选择（见 mergeRefRenames）
    const finalGroups = dropDnsExit
        ? outputGroups.filter((group) => group.name !== DNS_EXIT_LEGACY)
        : outputGroups;

    const config = {
        'mixed-port': 7890,
        'allow-lan': false,
        'bind-address': '127.0.0.1',
        ipv6: false,
        mode: 'rule',
        'log-level': 'info',
        'external-controller': '127.0.0.1:9090',
        // GEO 数据库走 jsDelivr 镜像，保证模板中 GEOIP/GEOSITE 规则与 geosite:* DNS 策略在大陆可用
        'geox-url': { ...GEOX_URLS },
        // 域名嗅探：还原硬编码 IP 直连流量的真实域名，命中模板中的域名分流规则
        sniffer: { ...DEFAULT_SNIFFER_CONFIG },
        dns: renameDnsProxyRef(
            resolveSafeDnsConfig(normalizedModel.settings?.customDnsOverride, {
                mode: normalizedModel.settings?.dnsMode,
                proxyGroup: DNS_PROXY_GROUP,
            }),
            merged
        ),
        proxies: normalizedModel.proxies.map((proxy) => {
            const normalizedProxy = normalizeWireGuardLocalAddresses(proxy);
            const name = normalizedProxy?.name;
            const renamed = nodeRenames.has(name) ? nodeRenames.get(name) : name;
            // 去 🌍 前缀：仅改写节点名，其余字段（凭据/端口/协议）保持不变
            return renamed === name ? normalizedProxy : { ...normalizedProxy, name: renamed };
        }),
        'proxy-groups': finalGroups.map((group) => {
            return {
                // 图标按旧名（带 emoji）解析，输出名称与成员引用统一映射为无 emoji 新名
                name: renameGroupName(group.name, merged),
                type: mapGroupType(group.type),
                proxies: filterAutoSelectMembers(group)
                    .map((member) => renameGroupName(member, merged)),
                filter:
                    Array.isArray(group.filters) && group.filters.length > 0
                        ? group.filters.join('|')
                        : undefined,
                icon: resolveGroupIcon(group.name),
                ...group.options,
            };
        }),
        'rule-providers': Object.keys(ruleProviders).length > 0 ? ruleProviders : undefined,
        rules: normalizedModel.rules
            .map((rule) => {
                // 仅映射规则的目标策略，不触碰规则匹配值
                const renamedRule = { ...rule, policy: renameGroupName(rule.policy, merged) };
                if (String(rule.type || '').toUpperCase() !== 'RULE-SET' || !rule.value) {
                    return mapRule(renamedRule, ruleProviderMap);
                }
                return mapRule(
                    { ...renamedRule, value: toClashRuleProviderUrl(rule.value) },
                    ruleProviderMap
                );
            })
            .filter(Boolean),
        profile: {
            'store-selected': true,
            'subscription-url': normalizedModel.settings.managedConfigUrl || '',
        },
    };

    let yamlStr = yaml.dump(config, {
        indent: 2,
        lineWidth: -1,
        noRefs: true,
        quotingType: '"',
        forceQuotes: false,
    });
    yamlStr = clashFix(yamlStr);
    return yamlStr;
}
