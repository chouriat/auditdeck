import { handleAuthRequest } from '../../../../server/auth-http';

export async function GET(request: Request): Promise<Response> {
  return handleAuthRequest(request);
}

export async function POST(request: Request): Promise<Response> {
  return handleAuthRequest(request);
}

export async function PATCH(request: Request): Promise<Response> {
  return handleAuthRequest(request);
}

export async function PUT(request: Request): Promise<Response> {
  return handleAuthRequest(request);
}

export async function DELETE(request: Request): Promise<Response> {
  return handleAuthRequest(request);
}
