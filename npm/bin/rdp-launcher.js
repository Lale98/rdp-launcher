#!/usr/bin/env node
// The exe is a GUI app: start it detached so the terminal is free right away.
const { spawn } = require("child_process");
const path = require("path");

const exe = path.join(__dirname, "..", "rdp-launcher.exe");
spawn(exe, process.argv.slice(2), { detached: true, stdio: "ignore" }).unref();
