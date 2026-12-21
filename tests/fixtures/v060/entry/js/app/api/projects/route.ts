import { getServerSession } from 'next-auth';
export async function GET(req: Request) {
  const session = await getServerSession(authOptions);
  if (!session) return new Response(null, { status: 401 });
  return Response.json([]);
}
export async function POST(req: Request) {
  const body = await req.json();
  return Response.json(body, { status: 201 });
}
