// ClaudeGuard — Clash Verge Rev / Mihomo 防漏分流扩展脚本模板
// 使用方法：Clash Verge -> 订阅 -> 右键当前订阅 -> 编辑扩展脚本（或全局扩展脚本）-> 粘贴保存
// 说明：将全部 Claude / Anthropic / 支付 / KYC / 风控遥测域名锁定到你的独享静态出口，
//       并强制开启 Fake-IP + DoH 防泄漏 DNS + TUN 严格路由 + 关闭 IPv6。

function main(config, profileName) {
  // === 1. 在此处填写你的独享静态住宅 / ISP 出口信息 ===
  var STATIC_SERVER = "__STATIC_SERVER__";      // 例如: 198.51.100.10
  var STATIC_PORT = __STATIC_PORT__;            // 例如: 443 或 1080
  var STATIC_TYPE = "__STATIC_TYPE__";          // "http" 或 "socks5"
  var STATIC_USER = "__STATIC_USER__";          // 若无认证留空 ""
  var STATIC_PASS = "__STATIC_PASS__";          // 若无认证留空 ""
  var DIALER_PROXY = "__DIALER_PROXY__";        // 前置中转分组名（如 "前置中转"）；直连静态 IP 请留空 ""

  var staticNode = {
    name: "Claude-Static-Exit",
    type: STATIC_TYPE,
    server: STATIC_SERVER,
    port: STATIC_PORT
  };
  if (STATIC_USER) staticNode.username = STATIC_USER;
  if (STATIC_PASS) staticNode.password = STATIC_PASS;
  if (STATIC_TYPE === "socks5") staticNode.udp = true;
  if (DIALER_PROXY) staticNode["dialer-proxy"] = DIALER_PROXY;

  var extraProxies = [staticNode];

  var extraGroups = [
    {
      name: "Claude-Static",
      type: "select",
      proxies: ["Claude-Static-Exit"]
    }
  ];

  // 如需链式代理且当前订阅尚无前置分组，可按需取消下方注释并填入你的机场中转节点名：
  // if (DIALER_PROXY) {
  //   extraGroups.push({
  //     name: DIALER_PROXY,
  //     type: "select",
  //     proxies: ["你的台湾/香港/日本前置节点名"]
  //   });
  // }

  // === 2. Claude 全生态防漏规则（主站 + API + Auth + 支付 + KYC + 风控遥测）===
  var extraRules = [
    "DOMAIN-SUFFIX,anthropic.com,Claude-Static",
    "DOMAIN-SUFFIX,claude.ai,Claude-Static",
    "DOMAIN-SUFFIX,claude.com,Claude-Static",
    "DOMAIN-SUFFIX,clau.de,Claude-Static",
    "DOMAIN-SUFFIX,claudeusercontent.com,Claude-Static",
    "DOMAIN-SUFFIX,claudemcpclient.com,Claude-Static",
    "DOMAIN-SUFFIX,claudemcpcontent.com,Claude-Static",
    "DOMAIN-SUFFIX,anthropic.auth0.com,Claude-Static",
    "DOMAIN-SUFFIX,anthropic.com.cdn.cloudflare.net,Claude-Static",
    "DOMAIN-SUFFIX,servd-anthropic-website.b-cdn.net,Claude-Static",
    "DOMAIN-SUFFIX,withpersona.com,Claude-Static",
    "DOMAIN-SUFFIX,frompersona.com,Claude-Static",
    "DOMAIN-SUFFIX,fpcdn.io,Claude-Static",
    "DOMAIN-SUFFIX,fptls.com,Claude-Static",
    "DOMAIN-SUFFIX,fpjs.io,Claude-Static",
    "DOMAIN-SUFFIX,statsigapi.net,Claude-Static",
    "DOMAIN-SUFFIX,featuregates.org,Claude-Static",
    "DOMAIN-SUFFIX,sentry.io,Claude-Static",
    "DOMAIN-SUFFIX,datadoghq.com,Claude-Static",
    "DOMAIN-SUFFIX,stripe.com,Claude-Static",
    "IP-CIDR,160.79.104.0/21,Claude-Static,no-resolve",
    "IP-CIDR6,2607:6bc0::/32,Claude-Static,no-resolve"
  ];

  config.proxies = extraProxies.concat(config.proxies || []);
  config["proxy-groups"] = extraGroups.concat(config["proxy-groups"] || []);
  config.rules = extraRules.concat(config.rules || []);

  // === 3. 防 DNS 泄漏：Fake-IP + 海外加密 DoH ===
  var dns = Object.assign({}, config.dns || {}, {
    enable: true,
    ipv6: false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "respect-rules": true,
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
    "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
    nameserver: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
  });
  delete dns.fallback;
  delete dns["fallback-filter"];
  delete dns["nameserver-policy"];
  config.dns = dns;

  // === 4. 锁定关闭 IPv6 与开启 TUN 严格路由 ===
  config.ipv6 = false;
  if (config.tun) {
    config.tun["strict-route"] = true;
  }

  return config;
}
