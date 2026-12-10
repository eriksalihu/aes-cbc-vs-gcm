// Module worker: runs the in-browser benchmark off the main thread. measure.js starts it with
// { type: 'start', options } and stops it with worker.terminate().
import { runBenchmark } from './bench-core.js';

self.onmessage = async ({ data }) => {
  if (data?.type !== 'start') return;
  let last = 0;
  try {
    const rows = await runBenchmark({
      ...data.options,
      onProgress: (progress) => {
        const now = performance.now();
        if (now - last > 100 || progress.done === progress.total) {
          last = now;
          self.postMessage({ type: 'progress', ...progress });
        }
      },
    });
    self.postMessage({ type: 'done', rows });
  } catch (e) {
    self.postMessage({ type: 'error', message: `${e.name}: ${e.message}` });
  }
};
