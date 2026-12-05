import { describe, expect, it } from 'vitest';
import { renderClashFromIniTemplate } from '../../functions/modules/subscription/template-pipeline.js';
import yaml from 'js-yaml';

// 旧名（带 emoji）→ 输出新名（纯文字）。图标仍按旧名解析。
const RENAMES = {
    '🚀 节点选择': '节点选择',
    '🌐 国外服务': '国外服务',
    '🔵 Google': 'Google',
    '🟢 ChatGPT': 'ChatGPT',
    '♻️ 自动选择': '自动选择',
    '🎯 指定节点': '指定节点',
    '🌐 DNS 出口': 'DNS 出口',
};
const ICONS = {
    '🚀 节点选择': 'Proxy.png',
    '🌐 国外服务': 'Final.png',
    '🔵 Google': 'Google_Search.png',
    '🟢 ChatGPT': 'ChatGPT.png',
    '♻️ 自动选择': 'Auto.png',
    '🎯 指定节点': 'Static.png',
    '🌐 DNS 出口': 'World_Map.png',
};
const base = 'https://fastly.jsdelivr.net/gh/Koolson/Qure/IconSet/Color/';
const OLD_NAMES = Object.keys(RENAMES);
const NEW_NAMES = Object.values(RENAMES);
const BUILTINS = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'GLOBAL']);

const ini = [
    '[custom]',
    'custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]🎯 指定节点`[]DIRECT',
    'custom_proxy_group=🌐 国外服务`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🔵 Google`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🟢 ChatGPT`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🌐 DNS 出口`url-test`.*`http://www.gstatic.com/generate_204`300',
    'custom_proxy_group=♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300',
    'custom_proxy_group=🎯 指定节点`select`.*',
    'custom_proxy_group=🎬 流媒体`select`[]🚀 节点选择`[]DIRECT',
    'ruleset=🌐 国外服务,https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list',
    'ruleset=🎬 流媒体,https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Netflix.list',
    'ruleset=🚀 节点选择,[]MATCH',
    '[Rule]',
    'DOMAIN-SUFFIX,google.com,🔵 Google',
    'DOMAIN-SUFFIX,openai.com,🟢 ChatGPT',
].join('\n');
// 节点名含 emoji（flag 由管线注入、🇭🇰 来自节点本身），用于确认节点名不被改动
const nodes = [
    'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#node-1',
    'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@y.example.com:443#🇭🇰 node-2',
].join('\n');
const renderOptions = { nodeList: nodes, ruleLevel: 'none', fileName: 'IconTest' };
const URL_TEST = {
    url: 'http://www.gstatic.com/generate_204',
    interval: 300,
};

function render(iniText, extra = {}) {
    return yaml.load(renderClashFromIniTemplate(iniText, { ...renderOptions, ...extra }));
}

function groupMap(output) {
    return Object.fromEntries((output['proxy-groups'] || []).map((g) => [g.name, g]));
}

function rulePolicy(rule) {
    return rule.slice(rule.lastIndexOf(',') + 1);
}

function dnsRefs(dns) {
    const refs = [];
    const walk = (value) => {
        if (typeof value === 'string') {
            if (value.includes('#')) refs.push(value.slice(value.lastIndexOf('#') + 1));
        } else if (Array.isArray(value)) {
            value.forEach(walk);
        } else if (value && typeof value === 'object') {
            Object.values(value).forEach(walk);
        }
    };
    walk(dns);
    return refs;
}

// 把新输出逆向映射回旧名，得到「旧语义」对象
function toLegacy(output) {
    const reverse = (name) => {
        const hit = Object.entries(RENAMES).find(([, newName]) => newName === name);
        return hit ? hit[0] : name;
    };
    const reverseDns = (value) => {
        if (typeof value === 'string') {
            const index = value.lastIndexOf('#');
            return index < 0 ? value : value.slice(0, index + 1) + reverse(value.slice(index + 1));
        }
        if (Array.isArray(value)) return value.map(reverseDns);
        if (value && typeof value === 'object') {
            return Object.fromEntries(
                Object.entries(value).map(([key, item]) => [key, reverseDns(item)])
            );
        }
        return value;
    };
    return {
        ...output,
        'proxy-groups': output['proxy-groups'].map((g) => ({
            ...g,
            name: reverse(g.name),
            proxies: (g.proxies || []).map(reverse),
        })),
        rules: output.rules.map((r) => {
            const index = r.lastIndexOf(',');
            return r.slice(0, index + 1) + reverse(r.slice(index + 1));
        }),
        dns: reverseDns(output.dns),
    };
}

describe('Clash group icons', () => {
    const output = render(ini);
    const groups = groupMap(output);

    it('outputs the six groups without emoji (DNS exit hidden when 节点选择 exists) and keeps icons resolved by legacy names', () => {
        for (const [oldName, newName] of Object.entries(RENAMES)) {
            if (oldName === '🌐 DNS 出口') continue;
            expect(groups[oldName], `legacy name still present: ${oldName}`).toBeUndefined();
            expect(groups[newName], `missing renamed group: ${newName}`).toBeDefined();
            expect(groups[newName].icon).toBe(base + ICONS[oldName]);
        }
        expect(groups['DNS 出口'], 'DNS exit group must be hidden').toBeUndefined();
        expect(groups['🌐 DNS 出口']).toBeUndefined();
        // 六个标准组 + 保留原名的 🎬 流媒体 = 7 组
        expect(Object.keys(groups)).toHaveLength(7);
    });

    it('does not strip the globe prefix when the result would collide with an existing node', () => {
        const dupNodes = [
            'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#dup',
            'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@y.example.com:443#🌍 dup',
        ].join('\n');
        const out = render(ini, { nodeList: dupNodes, addFlagEmoji: false });
        expect(out.proxies.map((p) => p.name)).toEqual(['dup', '🌍 dup']);
        // 引用同步保持原名，不产生悬空
        expect(groupMap(out)['指定节点'].proxies).toEqual(['dup', '🌍 dup']);
    });

    it('does not strip the globe prefix when the result would collide with a group name', () => {
        const gNodes = [
            'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#🌍 指定节点',
        ].join('\n');
        const out = render(ini, { nodeList: gNodes, addFlagEmoji: false });
        const g = groupMap(out);
        // 去前缀结果「指定节点」与新组名冲突：节点保持原名，组照常改名
        expect(out.proxies.map((p) => p.name)).toEqual(['🌍 指定节点']);
        expect(g['指定节点'].proxies).toEqual(['🌍 指定节点']);
        expect(g['🌍 指定节点']).toBeUndefined();
    });

    it('keeps the DNS exit group when no 节点选择 group exists', () => {
        const iniNoSelect = [
            '[custom]',
            'custom_proxy_group=🌐 国外服务`select`[]DIRECT',
            'custom_proxy_group=🌐 DNS 出口`url-test`.*`http://www.gstatic.com/generate_204`300',
            '[Rule]',
            'DOMAIN-SUFFIX,google.com,🌐 国外服务',
            'MATCH,🌐 国外服务',
        ].join('\n');
        const out = render(iniNoSelect);
        const g = groupMap(out);
        expect(g['DNS 出口'], 'DNS exit group must stay when 节点选择 is absent').toBeDefined();
        expect(g['🌐 DNS 出口']).toBeUndefined();
        expect([...new Set(dnsRefs(out.dns))]).toEqual(['DNS 出口']);
    });

    it('rewrites member references together with group names', () => {
        expect(groups['节点选择'].proxies).toEqual(['自动选择', '指定节点', 'DIRECT']);
        expect(groups['国外服务'].proxies).toEqual(['节点选择', 'DIRECT']);
        expect(groups['Google'].proxies).toEqual(['节点选择', 'DIRECT']);
        expect(groups['ChatGPT'].proxies).toEqual(['节点选择', 'DIRECT']);
    });

    it('only strips emoji from the seven groups and leaves node names untouched', () => {
        // 非内置组保留原名（含 emoji），其成员引用同步改为新名
        expect(groups['🎬 流媒体']).toEqual({
            name: '🎬 流媒体',
            type: 'select',
            proxies: ['节点选择', 'DIRECT'],
        });
        // 节点🌍前缀已去除（管线注入的地球前缀），用户自带 flag 保留
        expect(output.proxies.map((p) => p.name)).toEqual(['node-1', '🇭🇰 node-2']);
    });

    it('rewrites rule targets but keeps match values and custom groups intact', () => {
        expect(output.rules).toEqual([
            'DOMAIN-SUFFIX,google.com,Google',
            'DOMAIN-SUFFIX,openai.com,ChatGPT',
            'RULE-SET,proxygfwlist_0,国外服务',
            'RULE-SET,netflix_1,🎬 流媒体',
            'MATCH,节点选择',
        ]);
        for (const rule of output.rules) {
            expect(OLD_NAMES).not.toContain(rulePolicy(rule));
        }
    });

    it('rewrites DNS exit references to the shared 节点选择 group', () => {
        const refs = dnsRefs(output.dns);
        expect(refs.length).toBeGreaterThan(0);
        expect([...new Set(refs)]).toEqual(['节点选择']);
        expect(output.dns.nameserver).toEqual([
            'https://8.8.8.8/dns-query#节点选择',
            'https://1.1.1.1/dns-query#节点选择',
        ]);
        // 节点选择存在：DNS 出口独立组被隐藏，复用节点选择
        expect(groups['DNS 出口'], 'DNS exit group must be hidden').toBeUndefined();
    });

    it('rewrites DNS exit references inside an explicit DNS override', () => {
        const explicit = render(ini, {
            customDnsOverride: [
                'enable: true',
                'nameserver:',
                '  - https://8.8.8.8/dns-query#🌐 DNS 出口',
                'nameserver-policy:',
                '  "geosite:cn": [223.5.5.5]',
                '  "+.google.com": https://1.1.1.1/dns-query#🌐 DNS 出口',
            ].join('\n'),
        });
        expect(explicit.dns.nameserver).toEqual(['https://8.8.8.8/dns-query#节点选择']);
        expect(explicit.dns['nameserver-policy']['+.google.com']).toBe(
            'https://1.1.1.1/dns-query#节点选择'
        );
        expect(explicit.dns['nameserver-policy']['geosite:cn']).toEqual(['223.5.5.5']);
        expect([...new Set(dnsRefs(explicit.dns))]).toEqual(['节点选择']);
    });

    it('has no dangling references', () => {
        const targets = new Set([...Object.keys(groups), ...output.proxies.map((p) => p.name)]);
        for (const g of Object.values(groups)) {
            for (const p of g.proxies || []) {
                expect(targets.has(p) || BUILTINS.has(p), `dangling member ${p} in ${g.name}`).toBe(
                    true
                );
            }
        }
        for (const rule of output.rules) {
            const policy = rulePolicy(rule);
            expect(targets.has(policy) || BUILTINS.has(policy), `dangling rule ${rule}`).toBe(true);
        }
        for (const ref of dnsRefs(output.dns)) {
            expect(groups[ref], `dangling dns ref ${ref}`).toBeDefined();
        }
    });

    it('reverse mapping restores legacy semantics (full object equivalence)', () => {
        const legacy = toLegacy(render(ini));
        const proxyNames = output.proxies.map((p) => p.name);
        const autoProxies = [...proxyNames];

        const expectedGroups = [
            {
                name: '🚀 节点选择',
                type: 'select',
                proxies: ['♻️ 自动选择', '🎯 指定节点', 'DIRECT'],
                icon: base + 'Proxy.png',
            },
            {
                name: '🌐 国外服务',
                type: 'select',
                proxies: ['🚀 节点选择', 'DIRECT'],
                icon: base + 'Final.png',
            },
            {
                name: '🔵 Google',
                type: 'select',
                proxies: ['🚀 节点选择', 'DIRECT'],
                icon: base + 'Google_Search.png',
            },
            {
                name: '🟢 ChatGPT',
                type: 'select',
                proxies: ['🚀 节点选择', 'DIRECT'],
                icon: base + 'ChatGPT.png',
            },
            {
                name: '♻️ 自动选择',
                type: 'url-test',
                proxies: autoProxies,
                filter: '.*',
                icon: base + 'Auto.png',
                ...URL_TEST,
            },
            {
                name: '🎯 指定节点',
                type: 'select',
                proxies: autoProxies,
                filter: '.*',
                icon: base + 'Static.png',
            },
            { name: '🎬 流媒体', type: 'select', proxies: ['🚀 节点选择', 'DIRECT'] },
        ];
        const expectedRules = [
            'DOMAIN-SUFFIX,google.com,🔵 Google',
            'DOMAIN-SUFFIX,openai.com,🟢 ChatGPT',
            'RULE-SET,proxygfwlist_0,🌐 国外服务',
            'RULE-SET,netflix_1,🎬 流媒体',
            'MATCH,🚀 节点选择',
        ];
        // 节点选择存在时 DNS 出口独立组被隐藏：DNS 引用改指 🚀 节点选择
        const expectedForeign = [
            'https://8.8.8.8/dns-query#🚀 节点选择',
            'https://1.1.1.1/dns-query#🚀 节点选择',
        ];

        expect(legacy['proxy-groups']).toEqual(expectedGroups);
        expect(legacy.rules).toEqual(expectedRules);
        expect(legacy.dns.nameserver).toEqual(expectedForeign);
        expect(legacy.dns['nameserver-policy']['geosite:geolocation-!cn']).toEqual(expectedForeign);
        expect(legacy.dns.fallback).toEqual([]);
        expect(legacy.proxies).toEqual(output.proxies);
        // 逆向映射后不再残留任何新名
        const legacyRefs = [
            ...legacy['proxy-groups'].flatMap((g) => [g.name, ...(g.proxies || [])]),
            ...legacy.rules.map(rulePolicy),
            ...dnsRefs(legacy.dns),
        ];
        for (const ref of legacyRefs) {
            expect(NEW_NAMES, `unmapped new name after reverse mapping: ${ref}`).not.toContain(ref);
        }
    });

    it('reverse mapping restores legacy semantics for an explicit DNS override', () => {
        const override = {
            customDnsOverride: [
                'enable: true',
                'nameserver:',
                '  - https://8.8.8.8/dns-query#🌐 DNS 出口',
                'nameserver-policy:',
                '  "geosite:cn": [223.5.5.5]',
                '  "+.google.com": https://1.1.1.1/dns-query#🌐 DNS 出口',
            ].join('\n'),
        };
        const legacy = toLegacy(render(ini, override));
        // 节点选择存在：显式 override 中的 DNS 出口引用同样改指 🚀 节点选择
        expect(legacy.dns.nameserver).toEqual(['https://8.8.8.8/dns-query#🚀 节点选择']);
        expect(legacy.dns['nameserver-policy']['+.google.com']).toBe(
            'https://1.1.1.1/dns-query#🚀 节点选择'
        );
        expect(legacy.dns['nameserver-policy']['geosite:cn']).toEqual(['223.5.5.5']);
    });

    for (const name of ['constructor', 'toString', '__proto__']) {
        it(`does not match inherited property ${name}`, () => {
            const ini2 = ini.replace('🌐 DNS 出口', name);
            const result = render(ini2, { fileName: 'X' });
            const group = result['proxy-groups'].find((g) => g.name === name);
            expect(group).toBeDefined();
            expect(group).not.toHaveProperty('icon');
        });
    }

    it('does not add icon when no match', () => {
        const ini2 = ini.replace('🌐 DNS 出口', '自定义组');
        const p2 = render(ini2, { fileName: 'X' });
        const g = (p2['proxy-groups'] || []).find((x) => x.name === '自定义组');
        expect(g?.icon).toBeUndefined();
        expect(g?.name).toBe('自定义组');
    });
});

// B1 回归：节点名恰为旧组名、但对应策略组不存在时，成员/rules/DNS 引用不得被映射
describe('Clash group rename keeps node references that collide with legacy group names', () => {
    const nodeNamedLegacyGroup = [
        'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#🔵 Google',
    ].join('\n');
    const iniNoGoogleGroup = [
        '[custom]',
        'custom_proxy_group=🚀 节点选择`select`[]Other`[]DIRECT',
        'custom_proxy_group=Other`select`[]🔵 Google',
        'custom_proxy_group=🌐 DNS 出口`url-test`.*`http://www.gstatic.com/generate_204`300',
        '[Rule]',
        'DOMAIN-SUFFIX,google.com,🔵 Google',
        'MATCH,🚀 节点选择',
    ].join('\n');
    const explicitDns = {
        customDnsOverride: [
            'enable: true',
            'nameserver:',
            '  - https://8.8.8.8/dns-query#🔵 Google',
            '  - https://1.1.1.1/dns-query#🌐 DNS 出口',
        ].join('\n'),
    };
    const renderPlain = (iniText, extra = {}) =>
        render(iniText, { nodeList: nodeNamedLegacyGroup, addFlagEmoji: false, ...extra });

    it('keeps member and rule references to a node named like a missing legacy group', () => {
        const output = renderPlain(iniNoGoogleGroup);
        const groups = groupMap(output);

        expect(output.proxies.map((p) => p.name)).toEqual(['🔵 Google']);
        // 无对应策略组：引用仍是节点名，不被映射为 Google
        expect(groups['Other'].proxies).toEqual(['🔵 Google']);
        expect(groups['Google']).toBeUndefined();
        expect(output.rules).toEqual(['DOMAIN-SUFFIX,google.com,🔵 Google', 'MATCH,节点选择']);
        // 其余实际存在的组照常重命名
        expect(groups['节点选择'].icon).toBe(base + 'Proxy.png');
        // 节点选择存在：注入的 DNS 出口组被隐藏，DNS 引用改指节点选择
        expect(groups['DNS 出口']).toBeUndefined();
    });

    it('keeps DNS targets that point at a node named like a missing legacy group', () => {
        const output = renderPlain(iniNoGoogleGroup, explicitDns);
        expect(output.dns.nameserver).toEqual([
            'https://8.8.8.8/dns-query#🔵 Google',
            'https://1.1.1.1/dns-query#节点选择',
        ]);
        expect(output.dns.nameserver.some((s) => s.endsWith('#Google'))).toBe(false);
    });

    it('has no dangling references in the collision case', () => {
        const output = renderPlain(iniNoGoogleGroup);
        const groups = groupMap(output);
        const targets = new Set([...Object.keys(groups), ...output.proxies.map((p) => p.name)]);
        for (const g of Object.values(groups)) {
            for (const p of g.proxies || []) {
                expect(targets.has(p) || BUILTINS.has(p), `dangling member ${p}`).toBe(true);
            }
        }
        for (const rule of output.rules) {
            const policy = rulePolicy(rule);
            expect(targets.has(policy) || BUILTINS.has(policy), `dangling rule ${rule}`).toBe(true);
        }
    });

    it('skips renaming when the new name would collide with an existing node name', () => {
        const nodeNamedNewGroup = [
            'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#Google',
        ].join('\n');
        const iniWithGoogleGroup = [
            '[custom]',
            'custom_proxy_group=🔵 Google`select`[]Google',
            'custom_proxy_group=🚀 节点选择`select`[]🔵 Google`[]DIRECT',
            '[Rule]',
            'DOMAIN-SUFFIX,google.com,🔵 Google',
            'MATCH,🚀 节点选择',
        ].join('\n');
        const output = render(iniWithGoogleGroup, {
            nodeList: nodeNamedNewGroup,
            addFlagEmoji: false,
        });
        const groups = groupMap(output);

        // 新名 Google 被节点占用：组保持旧名，成员/rules 引用同步保持旧名
        expect(output.proxies.map((p) => p.name)).toEqual(['Google']);
        expect(groups['🔵 Google']?.proxies).toEqual(['Google']);
        expect(groups['🔵 Google']?.icon).toBe(base + 'Google_Search.png');
        expect(groups['节点选择'].proxies).toEqual(['🔵 Google', 'DIRECT']);
        expect(output.rules).toEqual(['DOMAIN-SUFFIX,google.com,🔵 Google', 'MATCH,节点选择']);
    });
});
