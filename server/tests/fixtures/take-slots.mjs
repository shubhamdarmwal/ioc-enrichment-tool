// Run by store.test.js as a separate program: tries to start `tries` calls and
// prints how many were allowed.
import { openStore } from '../../src/services/store.js';
import { createThrottle } from '../../src/services/throttle.js';

const [file, tries] = process.argv.slice(2);
const store = await openStore({ file, onProblem: console.error });
const throttle = createThrottle({ perMinute: 20, state: store.limitState('vt') });
let allowed = 0;
for (let i = 0; i < Number(tries); i += 1) {
  if ((await throttle.schedule(async () => {}, { maxWaitMs: 0 })).ok) allowed += 1;
}
store.close();
console.log(allowed);
