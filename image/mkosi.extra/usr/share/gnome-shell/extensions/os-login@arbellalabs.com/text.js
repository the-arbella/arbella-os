// Plain text helpers, no GNOME imports: strings.js, schools-model.js and image/tests/schools-model-test.mjs share them.

// Strip control and bidi characters, cap the length: school and app names are shown as plain text only.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;
export function cleanText(v, max) {
    return typeof v === 'string' ? v.replace(UNSAFE, '').trim().slice(0, max) : '';
}

export function fmt(template, name) {
    return template.split('%s').join(name);
}
