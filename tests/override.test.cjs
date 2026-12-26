const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../clash-verge-override.js"), "utf8");
const apply = (input) => {
  // Clash Verge compiles the script and main invocation together in this block.
  const wrapped = "try {\n" + source + "\nJSON.stringify(main(input, 'fixture'))\n} catch (err) { String(err) }";
  const result = vm.runInNewContext(wrapped, { input: structuredClone(input) });
  if (!result.startsWith("{")) throw new Error(result);
  return JSON.parse(result);
};
const remote = (name) => ({ name, type: "vless" });

test("Claude rules are idempotent and preserve daily routing and VM port", () => {
  const groups = [{ name: "Daily", type: "select", proxies: ["DIRECT", "Remote"] }];
  const rules = ["DOMAIN-SUFFIX,claude.ai,Daily", "MATCH,DIRECT"];
  const result = apply({ "allow-lan": true, "mixed-port": 7897, "proxy-groups": groups, rules, proxies: [remote("Remote")] });
  assert.equal(result.rules.filter(r => r === rules[0]).length, 1);
  assert.equal(result.rules.at(-1), "MATCH,DIRECT");
  assert.ok(result.rules.includes("PROCESS-NAME,claude.exe,Daily"));
  assert.deepEqual(result["proxy-groups"], groups);
  assert.equal(result["allow-lan"], true);
  assert.equal(result["mixed-port"], 7897);
  assert.equal(result.listeners, undefined);
  assert.deepEqual(apply(result), result);
});

test("no route is invented for missing groups or reserved targets", () => {
  for (const name of ["DIRECT", "REJECT", "Guard-Probe", "GLOBAL"]) {
    const input = { "proxy-groups": [{ name, type: "select" }], rules: ["MATCH," + name] };
    assert.deepEqual(apply(input), input);
  }
  assert.deepEqual(apply({}), {});
});

test("uses MATCH before the first selector and preserves an existing listener", () => {
  const listeners = [{ name: "Existing", port: 17897 }];
  const groups = ["First", "Daily"].map(name => ({ name, type: "select" }));
  const result = apply({ listeners, "proxy-groups": groups, rules: ["MATCH,Daily"] });
  assert.ok(result.rules.includes("PROCESS-NAME,claude.exe,Daily"));
  assert.deepEqual(result.listeners, listeners);
});

test("Windows preserves user TUN and DNS and puts loopback before the app rule", () => {
  const input = { "proxy-groups": [{ name: "Daily", type: "select" }], tun: { mtu: 1280 },
    dns: { listen: ":53", "nameserver-policy": { "test.invalid": ["system"] } } };
  const result = apply(input);
  assert.deepEqual(result.tun, input.tun);
  assert.deepEqual(result.dns, input.dns);
  assert.equal(result.ipv6, undefined);
  const loopback = result.rules.indexOf("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
  assert.ok(loopback >= 0 && loopback < result.rules.indexOf("PROCESS-NAME,claude.exe,Daily"));
});
