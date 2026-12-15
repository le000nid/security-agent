// Source-only controls for the Sample SAST rules.
const childProcess = require("node:child_process");
const apiKey = process.env.TRAINING_API_KEY;
const options = { rejectUnauthorized: true };

function examples(serialized) {
  childProcess.execFile("printf", ["training"]);
  return JSON.parse(serialized);
}

module.exports = { apiKey, options, examples };
