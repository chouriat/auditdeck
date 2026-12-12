export type DbErrorCode = 'NOT_FOUND' | 'CONFLICT' | 'VALIDATION_ERROR' | 'BAD_REQUEST';

export class DbError extends Error {
  public readonly code: DbErrorCode;
  public readonly status: 400 | 404 | 409 | 422;
  public readonly fields?: Readonly<Record<string, string>>;

  constructor(
    code: DbErrorCode,
    status: 400 | 404 | 409 | 422,
    message: string,
    fields?: Readonly<Record<string, string>>,
  ) {
    super(message);
    this.name = 'DbError';
    this.code = code;
    this.status = status;
    if (fields !== undefined) {
      this.fields = Object.freeze({ ...fields });
    }
  }
}

/**
 * Thrown whenever a requested or referenced entity does not exist or belongs to a different
 * organization. Maps to HTTP 404 per SPEC §10 ("Cross-tenant access returns 404, not 403").
 */
export class NotFoundError extends DbError {
  constructor(message = 'Resource not found') {
    super('NOT_FOUND', 404, message);
    this.name = 'NotFoundError';
  }
}

/**
 * Thrown on state/uniqueness conflicts (e.g. duplicate key/code, locked template version,
 * deleting the `isSelf` auditee, or removing the last `OWNER`). Maps to HTTP 409.
 */
export class ConflictError extends DbError {
  constructor(message: string) {
    super('CONFLICT', 409, message);
    this.name = 'ConflictError';
  }
}

/**
 * Thrown when domain/relational preconditions fail within an organization (e.g. setting both
 * `ownerUserId` and `ownerExternal`, or attaching a target that belongs to a different auditee).
 * Maps to HTTP 422.
 */
export class RepositoryValidationError extends DbError {
  constructor(message: string, fields?: Readonly<Record<string, string>>) {
    super('VALIDATION_ERROR', 422, message, fields);
    this.name = 'RepositoryValidationError';
  }
}
