import { describe, expect, it } from 'vitest';
import { renderClashFromIniTemplate } from '../../functions/modules/subscription/template-pipeline.js';
import yaml from 'js-yaml';

const ini = [
    '[custom]',
    'custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT',
    'custom_proxy_group=🌐 国外服务`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🔵 Google`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🟢 ChatGPT`select`[]🚀 节点选择`[]DIRECT',
    'custom_proxy_group=🌐 DNS 出口`url-test`.*`http://www.gstatic.com/generate_204`300',
    'custom_proxy_group=♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300',
    'custom_proxy_group=🎯 指定节点`select`.*',
    'ruleset=🚀 节点选择,[]MATCH',
].join('\n');
const nodes = 'ss://YWVzLTI1Ni1nY206cGFzc0Axa2V5QDEyMzpzc3I6MTIz@x.example.com:443#node-1';

describe('Clash group icons', () => {
    const parsed = yaml.load(
        renderClashFromIniTemplate(ini, {
            nodeList: nodes,
            ruleLevel: 'none',
            fileName: 'IconTest',
        })
    );
    const groups = Object.fromEntries((parsed['proxy-groups'] || []).map((g) => [g.name, g]));
    const base = 'https://fastly.jsdelivr.net/gh/Koolson/Qure/IconSet/Color/';

    it('adds icon to named groups', () => {
        expect(groups['🚀 节点选择']?.icon).toBe(base + 'Proxy.png');
        expect(groups['🌐 国外服务']?.icon).toBe(base + 'Final.png');
        expect(groups['🔵 Google']?.icon).toBe(base + 'Google.png');
        expect(groups['🟢 ChatGPT']?.icon).toBe(base + 'ChatGPT.png');
        expect(groups['🌐 DNS 出口']?.icon).toBe(base + 'World_Map.png');
        expect(groups['♻️ 自动选择']?.icon).toBe(base + 'Auto.png');
        expect(groups['🎯 指定节点']?.icon).toBe(base + 'Static.png');
    });

    it('keeps group names unchanged and no dangling proxies', () => {
        const names = new Set(Object.keys(groups));
        const parsed2 = yaml.load(
            renderClashFromIniTemplate(ini, {
                nodeList: nodes,
                ruleLevel: 'none',
                fileName: 'IconTest',
            })
        );
        const proxyNames = new Set((parsed2.proxies || []).map((p) => p.name));
        for (const g of Object.values(groups)) {
            for (const p of g.proxies || []) {
                expect(names.has(p) || proxyNames.has(p) || p === 'DIRECT' || p === 'REJECT').toBe(
                    true
                );
            }
        }
    });

    for (const name of ['constructor', 'toString', '__proto__']) {
        it(`does not match inherited property ${name}`, () => {
            const ini2 = ini.replace('🌐 DNS 出口', name);
            const result = yaml.load(
                renderClashFromIniTemplate(ini2, {
                    nodeList: nodes,
                    ruleLevel: 'none',
                    fileName: 'X',
                })
            );
            const group = result['proxy-groups'].find((g) => g.name === name);
            expect(group).toBeDefined();
            expect(group).not.toHaveProperty('icon');
        });
    }

    it('does not add icon when no match', () => {
        const ini2 = ini.replace('🌐 DNS 出口', '自定义组');
        const p2 = yaml.load(
            renderClashFromIniTemplate(ini2, { nodeList: nodes, ruleLevel: 'none', fileName: 'X' })
        );
        const g = (p2['proxy-groups'] || []).find((x) => x.name === '自定义组');
        expect(g?.icon).toBeUndefined();
    });
});
