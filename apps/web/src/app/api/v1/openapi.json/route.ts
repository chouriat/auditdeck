import document from '../../../../../openapi/openapi.json';
import { handler } from '../../../../server/handler';

/** PLAN 8.4: the OpenAPI 3.1 document for this API, for signed-in members. */
export const GET = handler<undefined, 'required'>({ allowWithoutMfa: true }, () => document);
