import { auth } from '@/auth';
export async function DELETE(req: Request) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  return new Response(null, { status: 204 });
}
