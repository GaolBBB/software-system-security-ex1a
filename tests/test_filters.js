"use strict";
const { strict: assert } = require("assert");
const {compileFilter} = require("../web/filters.js");
const rows=[
  {id:1,protocols:["IPv4","TCP","HTTP"],sport:48100,dport:8100,stream:1},
  {id:2,protocols:["IPv6","UDP"],sport:35000,dport:5300,stream:null},
  {id:3,protocols:["IPv4","ICMP"],sport:null,dport:null,stream:null},
  {id:4,protocols:["IPv4","TCP"],sport:8100,dport:48100,stream:1},
  {id:5,protocols:["IPv6","ICMPv6"],sport:null,dport:null,stream:null}
];
const owners=new Map([[401,new Set([1])]]);
const matches=source=>rows.filter(compileFilter(source,owners)).map(r=>r.id);
for(const [expr,ids] of [
  ["",[1,2,3,4,5]],["HtTp",[1]],["HTTP or IPv6 and UDP",[1,2]],
  ["(HTTP or IPv6) and not UDP",[1,5]],["TCP and not HTTP",[4]],
  ["pid=401 and stream=1",[1,4]],["port=8100",[1,4]],
  ["ICMPv6",[5]],["ICMP",[3]],["not (IPv6 or ICMP)",[1,4]]
]) assert.deepEqual(matches(expr),ids,expr);
for(const expr of ["HTTP UDP","HTTP and","(TCP","UDP or ()","pid=X","tcp)","xx"])
  assert.throws(()=>compileFilter(expr),Error,expr);
console.log("10 valid display filters and 7 syntax-error cases passed.");
