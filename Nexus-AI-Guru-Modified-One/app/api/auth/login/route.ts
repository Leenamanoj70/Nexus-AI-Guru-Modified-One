import { NextResponse } from "next/server";
import { studentsStore } from "@/lib/students-store";
import { parentsStore } from "@/lib/parents-store";
import { verifyPassword } from "@/lib/password";
import { ROLE_HOME } from "@/lib/roles";

// Always hit Firestore live — never statically prerendered at build time.
export const dynamic = "force-dynamic";

/**
 * POST /api/auth/login
 * body: { mode: "admin" | "student" | "parent", email, password }
 *
 * Admin login checks against ADMIN_EMAIL / ADMIN_PASSWORD environment
 * variables — set these in .env.local / Vercel / Netlify. This is what
 * makes "log in as admin, see a different version of the app" real:
 * the session cookie's role decides which portal (student vs admin)
 * every subsequent page renders, via middleware.ts.
 *
 * Student login checks the Firestore student record created at signup.
 * Parent login checks the Firestore parent record created at signup —
 * this mode didn't exist until now; /parent/* pages were unreachable
 * through any real authentication path before this.
 */
export async function POST(req: Request) {
  const { mode, email, password } = await req.json();

  if (!email || !password) {
    return NextResponse.json({ error: "Email and password are required." }, { status: 400 });
  }

  if (mode === "admin") {
    const adminEmail    = process.env.ADMIN_EMAIL;
    const adminPassword = process.env.ADMIN_PASSWORD;
    if (!adminEmail || !adminPassword) {
      return NextResponse.json(
        { error: "Admin login is not configured. Set ADMIN_EMAIL and ADMIN_PASSWORD in your environment variables." },
        { status: 503 },
      );
    }
    if (email.toLowerCase() !== adminEmail.toLowerCase() || password !== adminPassword) {
      return NextResponse.json({ error: "Incorrect email or password." }, { status: 401 });
    }

    const session = { userId: "admin", role: "admin" as const, name: "Admin" };
    const res = NextResponse.json({ ok: true, redirect: ROLE_HOME.admin });
    res.cookies.set("gg_session", JSON.stringify(session), {
      httpOnly: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 7,
    });
    return res;
  }

  if (mode === "student") {
    try {
      const student = await studentsStore.byEmail(email);
      if (!student || !verifyPassword(password, student.passwordHash)) {
        return NextResponse.json({ error: "Incorrect email or password." }, { status: 401 });
      }
      await studentsStore.touchLastActive(student.id);

      // Students don't currently have a protected /student/* prefix in
      // middleware.ts — this cookie is set for consistency and future use
      // (e.g. if you later want server-rendered student pages instead of
      // the current client-side localStorage session model).
      const session = { userId: student.id, role: "student" as const, name: student.name };
      const res = NextResponse.json({
        ok: true,
        redirect: "/dashboard",
        student: { id: student.id, name: student.name, email: student.email,
          className: student.className, syllabus: student.syllabus, languageId: student.languageId,
          schoolName: student.schoolName, state: student.state, district: student.district, place: student.place },
      });
      res.cookies.set("gg_session", JSON.stringify(session), {
        httpOnly: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 30,
      });
      return res;
    } catch (e: any) {
      // Never leak a raw gRPC/JSON-parse error directly to the screen —
      // give a clear, actionable message instead. Deliberately not
      // keyword-matching the error text (a malformed GOOGLE_CLOUD_KEY_JSON
      // throws a plain SyntaxError with none of the expected keywords,
      // which used to fall through to a vague, unhelpful message).
      console.error("[/api/auth/login student]", e.message);
      return NextResponse.json(
        {
          error: "The server hit a configuration problem — this isn't something you did wrong. " +
            "(Admin: check Netlify's function logs for this request for the exact cause — common ones are " +
            "GOOGLE_CLOUD_KEY_JSON being malformed/truncated, Firestore's database not created yet, or a wrong " +
            "GOOGLE_CLOUD_PROJECT_ID. See .env.example.)",
        },
        { status: 500 },
      );
    }
  }

  if (mode === "parent") {
    try {
      const parent = await parentsStore.byEmail(email);
      if (!parent || !verifyPassword(password, parent.passwordHash)) {
        return NextResponse.json({ error: "Incorrect email or password." }, { status: 401 });
      }
      await parentsStore.touchLastActive(parent.id);

      const session = { userId: parent.id, role: "parent" as const, name: parent.name };
      const res = NextResponse.json({ ok: true, redirect: ROLE_HOME.parent });
      res.cookies.set("gg_session", JSON.stringify(session), {
        httpOnly: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 30,
      });
      return res;
    } catch (e: any) {
      console.error("[/api/auth/login parent]", e.message);
      return NextResponse.json(
        {
          error: "The server hit a configuration problem — this isn't something you did wrong. " +
            "(Admin: check Netlify's function logs for this request for the exact cause — common ones are " +
            "GOOGLE_CLOUD_KEY_JSON being malformed/truncated, Firestore's database not created yet, or a wrong " +
            "GOOGLE_CLOUD_PROJECT_ID. See .env.example.)",
        },
        { status: 500 },
      );
    }
  }

  return NextResponse.json({ error: "Invalid login mode." }, { status: 400 });
}
