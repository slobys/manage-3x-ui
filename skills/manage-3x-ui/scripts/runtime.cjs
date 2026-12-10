"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {createHash} = require("node:crypto");

const windows = process.platform === "win32";
const data = path.resolve(process.env.XUI_DATA_HOME || path.join(
  (windows ? process.env.LOCALAPPDATA : process.env.XDG_DATA_HOME) ||
    path.join(os.homedir(), windows ? "AppData/Local" : ".local/share"), "manage-3x-ui"));
const venv = path.join(data, "venv");
const venvPython = path.join(venv, windows ? "Scripts/python.exe" : "bin/python");
const systemPython = process.env.XUI_PYTHON || process.env.PYTHON || (windows ? "python" : "python3");

function python() {
  return process.env.XUI_PYTHON || (fs.existsSync(venvPython) ? venvPython : systemPython);
}

function workspace(host, cwd) {
  const location = fs.realpathSync(cwd);
  const key = createHash("sha256").update(windows ? location.toLowerCase() : location).digest("hex");
  const dir = path.join(data, "workspaces", host, key);
  fs.mkdirSync(dir, {recursive:true, mode:0o700});
  return dir;
}

module.exports = {data, python, systemPython, venv, venvPython, workspace};
