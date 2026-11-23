// Writes dist/index.html from index.html with the Subresource Integrity hashes (sha384) of dist/share.js and
// dist/share.css (spec/08 §7). Part of build.sh; deterministic.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sri = (file) => 'sha384-' + createHash('sha384').update(readFileSync(file)).digest('base64');
const template = readFileSync('index.html', 'utf8');
for (const marker of ['%SRI_JS%', '%SRI_CSS%']) {
  if (template.split(marker).length !== 2) {
    throw new Error(`index.html: marker ${marker} must appear exactly once`);
  }
}
writeFileSync('dist/index.html',
  template.replace('%SRI_JS%', sri('dist/share.js')).replace('%SRI_CSS%', sri('dist/share.css')));
