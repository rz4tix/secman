import path from 'path';
import { fileURLToPath } from 'url';
import { build } from 'rolldown';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const result = await build({
  input: path.resolve(__dirname, 'src/main.tsx'),
  plugins: [
    {
      name: 'test-full',
      resolveId(id) {
        return null; // use default
      },
      transform(code, id) {
        if (id.includes('Dashboard.tsx')) {
          console.log('TRANSFORM Dashboard.tsx - starts with:', code.substring(0, 50));
          if (code.includes('UNIQUE_DASHBOARD')) {
            console.log('  HAS UNIQUE MARKER!');
          }
        }
        return null;
      }
    }
  ],
  moduleTypes: {
    '.tsx': 'tsx',
    '.ts': 'ts',
    '.css': 'css',
  },
  resolve: {
    extensions: ['.mjs', '.js', '.ts', '.tsx', '.jsx', '.json'],
  },
  output: {
    format: 'esm',
    dir: '/tmp/rolldown-test-out2',
    entryFileNames: 'bundle.js',
  },
});

const [bundle] = result.output;
const outputStr = typeof bundle.code === 'string' ? bundle.code : bundle.content?.toString() || '';
console.log('Output contains UNIQUE_DASHBOARD:', outputStr.includes('UNIQUE_DASHBOARD'));
console.log('Output contains /projects:', outputStr.includes('/projects'));
console.log('Output contains /profile:', outputStr.includes('/profile'));
console.log('Output length:', outputStr.length);
