import { boot } from './state.js';
import { connect } from './transport.js';
import { bootShared } from './shared.js';

connect(boot.tokenRequired, async () => {
  const controls = boot.pond ? null : await import('./operator.js');
  bootShared(controls);
});
