import { getToken } from 'next-auth/jwt';
export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) return Response.redirect(new URL('/login', req.url));
}
export const config = { matcher: ['/api/admin/:path*'] };
