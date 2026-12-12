import { handler } from '../../../../server/handler';
import {
  getMeProfile,
  MeQuerySchema,
  UpdateMeInputSchema,
  updateMeProfile,
} from '../../../../server/services/me';

export const GET = handler(
  {
    auth: 'required',
    input: MeQuerySchema,
  },
  async ({ actor, input, authorize }) => {
    return getMeProfile(actor, input, authorize);
  },
);

export const PATCH = handler(
  {
    auth: 'required',
    input: UpdateMeInputSchema,
  },
  async ({ actor, input }) => {
    return updateMeProfile(actor, input);
  },
);
