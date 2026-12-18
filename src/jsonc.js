// JSONC -> JS value. Handles // and /* */ comments and trailing commas,
// respecting string literals. Used for opencode.json(c) and profile files.

export function parseJsonc(text, filename = "<jsonc>") {
  const s = String(text);
  let i = 0;
  const err = (msg) => new Error(`${filename}: ${msg} (at offset ${i})`);

  function skipTrivia() {
    for (;;) {
      while (i < s.length && /[ \t\r\n]/.test(s[i])) i++;
      if (s.startsWith("//", i)) {
        while (i < s.length && s[i] !== "\n") i++;
        continue;
      }
      if (s.startsWith("/*", i)) {
        const j = s.indexOf("*/", i + 2);
        if (j === -1) throw err("unterminated block comment");
        i = j + 2;
        continue;
      }
      return;
    }
  }

  function parseString() {
    // s[i] === '"'
    let j = i + 1;
    while (j < s.length) {
      if (s[j] === "\\") { j += 2; continue; }
      if (s[j] === '"') break;
      j++;
    }
    if (j >= s.length) throw err("unterminated string");
    const raw = s.slice(i, j + 1);
    i = j + 1;
    try { return JSON.parse(raw); } catch (e) { throw err(`invalid string: ${e.message}`); }
  }

  function parseValue() {
    skipTrivia();
    const c = s[i];
    if (c === "{") return parseObject();
    if (c === "[") return parseArray();
    if (c === '"') return parseString();
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(s.slice(i));
    if (m) { i += m[0].length; return Number(m[0]); }
    if (s.startsWith("true", i)) { i += 4; return true; }
    if (s.startsWith("false", i)) { i += 5; return false; }
    if (s.startsWith("null", i)) { i += 4; return null; }
    throw err(`unexpected character ${JSON.stringify(c)}`);
  }

  function parseObject() {
    const obj = {};
    i++; // {
    skipTrivia();
    if (s[i] === "}") { i++; return obj; }
    for (;;) {
      skipTrivia();
      if (s[i] !== '"') throw err("object key must be a string");
      const key = parseString();
      skipTrivia();
      if (s[i] !== ":") throw err("expected ':' in object");
      i++;
      obj[key] = parseValue();
      skipTrivia();
      if (s[i] === ",") {
        i++; skipTrivia();
        if (s[i] === "}") { i++; return obj; } // trailing comma
        continue;
      }
      if (s[i] === "}") { i++; return obj; }
      throw err("expected ',' or '}' in object");
    }
  }

  function parseArray() {
    const arr = [];
    i++; // [
    skipTrivia();
    if (s[i] === "]") { i++; return arr; }
    for (;;) {
      arr.push(parseValue());
      skipTrivia();
      if (s[i] === ",") {
        i++; skipTrivia();
        if (s[i] === "]") { i++; return arr; } // trailing comma
        continue;
      }
      if (s[i] === "]") { i++; return arr; }
      throw err("expected ',' or ']' in array");
    }
  }

  const value = parseValue();
  skipTrivia();
  if (i < s.length) throw err("trailing characters after value");
  return value;
}
