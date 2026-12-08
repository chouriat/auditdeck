import { describe, expect, it } from 'vitest';

import {
  ActionInputBaseSchema,
  ActionInputSchema,
  FindingInputBaseSchema,
  FindingInputSchema,
  refineActionInput,
  refineFindingInput,
} from '../src/index.js';

describe('input schemas can be derived for partial updates', () => {
  it('lets update schemas use .partial() on the base and keep the cross-field rules', () => {
    const findingUpdate = FindingInputBaseSchema.partial().superRefine(refineFindingInput);
    expect(findingUpdate.safeParse({ title: 'Renamed' }).success).toBe(true);
    expect(findingUpdate.safeParse({ cvssScore: 7.5 }).success).toBe(false);

    const actionUpdate = ActionInputBaseSchema.partial().superRefine(refineActionInput);
    expect(actionUpdate.safeParse({ title: 'Renamed' }).success).toBe(true);
    expect(
      actionUpdate.safeParse({ ownerUserId: 'usr_1', ownerExternal: { name: 'Vendor' } }).success,
    ).toBe(false);
  });

  it('keeps the create schemas enforcing the same rules', () => {
    expect(
      FindingInputSchema.safeParse({
        title: 'T',
        description: 'D',
        areaKey: 'AC',
        likelihood: 3,
        impact: 3,
        cvssScore: 7.5,
      }).success,
    ).toBe(false);
    expect(
      ActionInputSchema.safeParse({
        title: 'T',
        dueDate: '2027-01-07',
        ownerUserId: 'usr_1',
        ownerExternal: { name: 'Vendor' },
      }).success,
    ).toBe(false);
  });
});
