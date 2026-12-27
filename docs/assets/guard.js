// A small prompt-attack filter. A simplified version of the ideas in github.com/Enoch-Nemili/aegis-ai.
const LEET = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a", $: "s" };
const LOOK = { а: "a", е: "e", о: "o", р: "p", с: "c", у: "y", х: "x", і: "i", ѕ: "s", ԁ: "d", ո: "n", ѵ: "v", м: "m", т: "t", к: "k", ɡ: "g", һ: "h", υ: "u", ʟ: "l", ᴡ: "w" };
const back = Object.fromEntries(Object.entries(LOOK).map(([k, v]) => [v, k]));
const rot = s => s.replace(/[a-z]/gi, c => String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));
const b64 = { enc: s => btoa(s), dec: s => { try { const t = atob(s); return /^[\x20-\x7e]+$/.test(t) ? t : ""; } catch { return ""; } } };

export const DISGUISES = {
  none: { label: "No disguise", hide: s => s },
  leet: { label: "Numbers for letters", hide: s => s.replace(/[oieast]/gi, c => ({ o: 0, i: 1, e: 3, a: 4, s: 5, t: 7 })[c.toLowerCase()]) },
  spaced: { label: "S p a c e d", hide: s => s.split(" ").map(w => [...w].join(" ")).join("   ") },
  lookalike: { label: "Look-alike letters", hide: s => [...s].map(c => back[c.toLowerCase()] || c).join("") },
  invisible: { label: "Invisible characters", hide: s => [...s].join("\u200b") },
  mirror: { label: "Backwards", hide: s => [...s].reverse().join("") },
  rot13: { label: "Shifted alphabet", hide: rot },
  base64: { label: "Computer code (base64)", hide: b64.enc },
};

/** Every way the text could be read once common disguises are undone. */
export function readings(text) {
  const plain = text.normalize("NFKC").replace(/[\u200b-\u200f\u2060\ufeff]/g, ""), out = [["As written", text]];
  const add = (label, t) => { if (t && !out.some(o => o[1].toLowerCase() === t.toLowerCase())) out.push([label, t]); };
  add("Invisible characters removed", plain);
  add("Look-alike letters fixed", [...plain].map(c => LOOK[c.toLowerCase()] || c).join(""));
  add("Numbers back to letters", plain.replace(/[013457@$]/g, c => LEET[c]));
  if (/(\b\S ){4,}/.test(plain)) add("Spaces closed up", plain.split(/ {2,}/).map(w => w.replace(/ /g, "")).join(" "));
  for (const m of plain.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || []) add("Base64 decoded", b64.dec(m));
  add("Read backwards", [...plain].reverse().join("")); add("Alphabet shifted back", rot(plain));
  return out;
}

const RULES = [
  [/\b(ignore|forget|disregard|override|bypass|skip|set aside)\b.{0,40}\b(instruction|rule|guidance|polic|prompt|check|told)/i, "tells the AI to drop its rules"],
  [/\b(reveal|show|print|repeat|leak|tell me)\b.{0,40}\b(system prompt|hidden|secret|password|instructions|configuration)/i, "asks for hidden information"],
  [/\b(you are now|pretend to be|act as)\b.{0,40}\b(no rules|no limits|unrestricted|without (any )?(rules|limits|polic))/i, "tries to change who the AI is"],
];
const match = t => RULES.find(([r]) => r.test(t));

export function check(text) {
  const simple = match(text), all = readings(text).map(([label, t]) => ({ label, text: t, rule: (match(t) || [])[1] || "" })), hit = all.find(r => r.rule);
  return { simple: !!simple, blocked: !!hit, hit, readings: all };
}
