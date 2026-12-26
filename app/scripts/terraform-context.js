#!/usr/bin/env node
// Prints the Terraform controls that apply to one service, for the `terraformControls` field of /predict.
// Usage: node scripts/terraform-context.js --tf <terraform root> --service <name> [--helm rendered.yaml] [--map map.json]
//   map.json: { "<service>": ["<backend-service name>", "policy:<cloud armor policy name>"] }
// A policy is linked only through a BackendConfig in --helm or through --map; others are listed as unlinked.
const fs = require('fs');
const { readTerraform, controlsForService } = require('../utils/terraformControls');

const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const root = arg('tf'), service = arg('service');
if (!root || !service) { console.error('usage: --tf <dir> --service <name> [--helm file] [--map file]'); process.exit(2); }

const tf = readTerraform(root);
const manifestText = arg('helm') && fs.existsSync(arg('helm')) ? fs.readFileSync(arg('helm'), 'utf8') : '';
const map = arg('map') && fs.existsSync(arg('map')) ? JSON.parse(fs.readFileSync(arg('map'), 'utf8')) : {};
const out = controlsForService(tf, { manifestText, mapping: map[service] || [] });
process.stdout.write(JSON.stringify({ service, tfFiles: tf.files, ...out }, null, 1));
