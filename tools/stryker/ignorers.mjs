// Stryker plugins: code that is not mutated.
import { declareValuePlugin, PluginKind } from '@stryker-mutator/api/plugin';

const isClass = (p) => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === 'class';

/**
 * Class names: JSX className="…", { class: '…' } of the popup's el(), arguments of cn(…). A changed class changes only
 * the look, which no unit test checks, so these mutants would survive everywhere and hide the ones that matter.
 */
const styles = {
  shouldIgnore({ node: n }) {
    const look =
      (n.type === 'JSXAttribute' && n.name.name === 'className') ||
      isClass(n) ||
      (n.type === 'ObjectExpression' && n.properties.length === 1 && isClass(n.properties[0])) ||
      (n.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === 'cn');
    return look ? 'class names (look only)' : undefined;
  },
};

/**
 * Values computed once on import (tables of texts, codes, item types), for `ui`: each such mutant needs the whole
 * suite, a twentieth of the mutants took almost half of the time. Stryker's own `ignoreStatic` is no use here: it
 * runs those that a test also touches without loading the module again and reports them as survived. Functions and
 * classes at the top level are mutated as usual.
 */
const tables = {
  shouldIgnore(path) {
    if (!path.isExpression() || path.isFunction() || path.isClass() || path.getFunctionParent() !== null) {
      return undefined;
    }
    if (path.findParent((p) => p.isClassBody()) !== null) {
      return undefined;
    }
    let code = false;
    path.traverse({
      'Function|Class': (p) => {
        code = true;
        p.stop();
      },
    });
    return code ? undefined : 'computed once on import';
  },
};

export const strykerPlugins = [
  declareValuePlugin(PluginKind.Ignore, 'styles', styles),
  declareValuePlugin(PluginKind.Ignore, 'tables', tables),
];
