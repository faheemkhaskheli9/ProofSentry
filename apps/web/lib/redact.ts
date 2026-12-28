/** Hide likely personal details before anything leaves the device. Links are kept because they are evidence. */
const RULES: [RegExp, string][] = [
  [/[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}/gu, "[email]"],
  [/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}\b/g, "[account]"],
  [/\b\d{5}-\d{7}-\d\b/g, "[id number]"],
  [/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, "[card or account]"],
  [/(?<![\d/.])\+?\d(?:[ ()-]?\d){8,13}(?!\d)/g, "[phone]"],
  [/(?<!\d|\d[/.,:-])\d{4,8}(?!\d|[/.,:-]\d)/g, "[number]"],
];

export function redact(text: string): string {
  return text
    .split(/((?:https?:\/\/|www\.)\S+)/i)
    .map((part, index) => (index % 2 ? part : RULES.reduce((value, [rule, label]) => value.replace(rule, label), part)))
    .join("");
}
