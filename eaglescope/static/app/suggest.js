// Suggestions for the query bar, from the word being typed.
//
// Pure functions, so they can be tested without the page. The syntax they
// complete is the syntax of parseOmnibox (lib.js) and product: (query/products.py).

const MAX = 8;

// The word the cursor is in: the text after the last space.
export function currentWord(text) {
  const match = String(text || '').match(/\S*$/);
  return match ? match[0] : '';
}

// The bar with its last word replaced by `insert`.
export function replaceWord(text, insert) {
  const word = currentWord(text);
  return String(text || '').slice(0, String(text || '').length - word.length) + insert;
}

function quoteIfNeeded(value) {
  return /\s/.test(value) ? `"${value}"` : value;
}

// columns: catalogue columns ({key, label, filter, description})
// facets:  {key: [{value, label, count}]}, from the current result
// products: [{name, count}], every product on the run
// Returns [{label, hint, insert}], at most MAX entries.
export function suggestFor(text, { columns = [], facets = {}, products = [] } = {}) {
  const word = currentWord(text);
  if (!word) return [];
  const byKey = Object.fromEntries(columns.map((c) => [c.key, c]));

  // product:NAME and product:!NAME
  const product = word.match(/^(-?)product:(!?)(.*)$/);
  if (product) {
    const needle = product[3].toLowerCase();
    return products
      .filter((p) => p.name.toLowerCase().startsWith(needle))
      .slice(0, MAX)
      .map((p) => ({
        label: p.name,
        hint: `${p.count} endpoint${p.count === 1 ? '' : 's'}`,
        insert: `${product[1]}product:${product[2]}${quoteIfNeeded(p.name)}`,
      }));
  }

  // column:value — the values the current result actually has for that column.
  const pair = word.match(/^(-?)([A-Za-z_][\w.]*):(!?)(.*)$/);
  if (pair && byKey[pair[2]]) {
    const [, neg, key, bang, typed] = pair;
    const needle = typed.replace(/^"/, '').toLowerCase();
    return (facets[key] || [])
      .filter((opt) => String(opt.value).toLowerCase().startsWith(needle))
      .slice(0, MAX)
      .map((opt) => ({
        label: String(opt.label ?? opt.value),
        hint: `${opt.count}`,
        insert: `${neg}${key}:${bang}${quoteIfNeeded(String(opt.value))}`,
      }));
  }

  // A column name (or a flag, or a comparison) being typed.
  const name = word.match(/^(-?)([A-Za-z_][\w.]*)$/);
  if (name) {
    const [, neg, typed] = name;
    const needle = typed.toLowerCase();
    return columns
      .filter((c) => c.filter && (c.key.toLowerCase().includes(needle)
        || c.label.toLowerCase().includes(needle)))
      .sort((a, b) => Number(!a.key.toLowerCase().startsWith(needle))
        - Number(!b.key.toLowerCase().startsWith(needle)))
      .slice(0, MAX)
      .map((c) => ({
        label: c.label,
        hint: c.key,
        insert: c.filter === 'bool' ? `${neg}${c.key}`
          : c.filter === 'range' ? `${neg}${c.key}>=`
          : `${neg}${c.key}:`,
      }));
  }

  return [];
}
