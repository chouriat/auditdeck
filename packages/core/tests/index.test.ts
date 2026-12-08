import { describe, expect, it } from 'vitest';

import { APP_NAME } from '../src/index.js';

describe('@auditdeck/core scaffold', () => {
  it('exports the default APP_NAME constant', () => {
    expect(APP_NAME).toBe('AuditDeck');
  });
});
