"use strict";
const assert = require("node:assert/strict");
const {run} = require("../scripts/fast_hy2.cjs");

// The protocol matrix uses the independent-client option. The picker suite exercises shared accounts.
module.exports = function independent(request, api, local) {
  if (request.mode !== "create") return run(request, api, local);
  let offer;
  async function panel(name, args) {
    if (name === "list_clients") return {items:[],total:0,pageSize:100,page:1};
    return api(name,args);
  }
  async function user(action, args) {
    if (action === "offer") {
      offer = args;
      return {status:"awaiting_client",menuId:"a".repeat(32),options:[],newOption:0};
    }
    if (action === "pick") {
      assert.equal(args.choice, "0");
      return {status:"picked",number:0,menuId:args.menuId,request:offer.request,panel:offer.panel,target:offer.target};
    }
    if (action === "lock_choice") {
      assert.equal(args.number,0);
      assert.equal(args.panel,offer.panel);
      assert.equal(args.target,offer.target);
      return {locked:true};
    }
    if (action === "finish_choice") return {complete:true};
    return local(action,args);
  }
  return run(request,panel,user).then(menu => {
    assert.equal(menu.status,"awaiting_client");
    return run({mode:"confirm",menuId:menu.menuId,choice:"0"},panel,user);
  });
};
