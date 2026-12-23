module.exports = function leftpad(str, len, ch) {
  ch = ch === undefined ? " " : ch;
  var code = "var s = String(str); while (s.length < len) s = ch + s; s";
  return eval(code);
};
