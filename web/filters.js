"use strict";
const protocolNames = ["HTTP", "TCP", "UDP", "IPv4", "IPv6", "ICMP", "ICMPv6"];
function compileFilter(source, members = new Map()) {
  const tokens = source.toLowerCase().match(/[()]|[^\s()]+/g) || [];
  if (!tokens.length) return () => true;
  if (tokens.length > 150) throw Error("过滤表达式过长");
  let at = 0;
  function atom() {
    const token = tokens[at++];
    if (token === "not") {
      const inner = atom();
      return row => !inner(row);
    }
    if (token === "(") {
      const inner = disjunction();
      if (tokens[at++] !== ")") throw Error("缺少右括号");
      return inner;
    }
    const protocol = protocolNames.find(p => p.toLowerCase() === token);
    if (protocol) return row => row.protocols.includes(protocol);
    const field = /^(stream|pid|port)=(\d+)$/.exec(token);
    if (field) {
      const number = Number(field[2]);
      if (field[1] === "stream") return row => row.stream === number;
      if (field[1] === "port") return row => row.sport === number || row.dport === number;
      return row => members.get(number)?.has(row.stream) || false;
    }
    throw Error("支持协议名、port=N、stream=N、pid=N，以及 and / or / not 与括号");
  }
  function conjunction() {
    const parts = [atom()];
    while (tokens[at] === "and") { at++; parts.push(atom()); }
    return row => parts.every(fn => fn(row));
  }
  function disjunction() {
    const parts = [conjunction()];
    while (tokens[at] === "or") { at++; parts.push(conjunction()); }
    return row => parts.some(fn => fn(row));
  }
  const result = disjunction();
  if (at !== tokens.length) throw Error("两个条件之间需要 and 或 or");
  return result;
}
if (typeof module !== "undefined") module.exports = {compileFilter, protocolNames};
