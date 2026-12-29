import path from 'path';
const __dirname = process.cwd();

// Minimal Rolldown test
const rolldown = await import('rolldown');
console.log('Rolldown version:', rolldown.VERSION || 'unknown');

// Try building a simple test
const bundle = await rolldown.build({
  input: path.join(__dirname, 'src/main.tsx'),
  plugins: [
    {
      name: 'test-resolve',
      resolveId(id) {
        console.log('resolveId:', id);
        return null; // Allow default resolution
      },
      transform(code, id) {
        if (id.includes('Layout')) {
          console.log('TRANSFORM Layout.tsx, length:', code.length);
          console.log('Contains /projects:', code.includes('/projects'));
        }
        return null;
      }
    }
  ],
  moduleTypes: {
    '.tsx': 'tsx',
    '.ts': 'ts',
  },
  outDir: '/tmp/roldown-test-out',
});

console.log('Output:', bundle.output);
