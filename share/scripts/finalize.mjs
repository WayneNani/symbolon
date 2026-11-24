// Writes dist/index.html from index.html with the Subresource Integrity hashes (sha384) of dist/share.js and
// dist/share.css (spec/08 §7), and dist/request.html from request.html with those of dist/request.js and
// dist/request.css (spec/18 §8). Part of build.sh; deterministic.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sri = (file) => 'sha384-' + createHash('sha384').update(readFileSync(file)).digest('base64');
for (const [html, js, css] of [['index.html', 'share.js', 'share.css'], ['request.html', 'request.js', 'request.css']]) {
  const template = readFileSync(html, 'utf8');
  for (const marker of ['%SRI_JS%', '%SRI_CSS%']) {
    if (template.split(marker).length !== 2) {
      throw new Error(`${html}: marker ${marker} must appear exactly once`);
    }
  }
  writeFileSync(`dist/${html}`,
    template.replace('%SRI_JS%', sri(`dist/${js}`)).replace('%SRI_CSS%', sri(`dist/${css}`)));
}
