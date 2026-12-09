// Child process for test/refresh-lock.test.mjs: holds a refresh lock for a while, as a second
// Loop process on the same data folder would.
import { withRefreshLock } from '../../lib/storage/refresh-lock.mjs';

const [dir, family, holdMs] = process.argv.slice(2);
await withRefreshLock(dir, family, async () => {
  process.send?.('locked');
  await new Promise((resolve) => setTimeout(resolve, Number(holdMs) || 300));
  process.send?.('releasing');
});
process.exit(0);
