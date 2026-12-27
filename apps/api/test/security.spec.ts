import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import sharp from 'sharp';
import { PrismaService } from '../src/prisma/prisma.service';
import { ACCESS_COOKIE, REFRESH_COOKIE } from '../src/common/auth';
import {
  ageOtps,
  assertLedgerInvariant,
  balanceOf,
  createTestApp,
  FakeMail,
  login,
  makeUser,
  resetDb,
} from './helpers';

const cookieOf = (res: request.Response, name: string) =>
  ([] as string[])
    .concat(res.headers['set-cookie'] ?? [])
    .find((c) => c.startsWith(`${name}=`))
    ?.split(';')[0];

const future = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

describe('TEMBO Security Test Suite (SEC-01 to SEC-18)', () => {
  let app: INestApplication;
  let prisma: PrismaService;
  let mail: FakeMail;

  beforeAll(async () => ({ app, prisma, mail } = await createTestApp()));
  beforeEach(async () => {
    await resetDb(prisma);
    mail.sent = [];
  });
  afterAll(async () => app.close());

  // ════════════════════════════════════════════════════════════════
  // SEC-01: Authentication
  // ════════════════════════════════════════════════════════════════
  describe('SEC-01 Authentication', () => {
    it('SEC-001: ปฏิเสธการเข้าสู่ระบบด้วยรหัสผ่านผิด และไม่ส่ง OTP', async () => {
      const { agent } = await login(app, prisma, mail, 'sec01@cmu.ac.th');
      await agent.post('/auth/password').send({ password: 'ValidPass#1' }).expect(200);
      mail.sent = [];

      await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'sec01@cmu.ac.th', password: 'WrongPass#1' })
        .expect(401);

      expect(mail.lastCode('sec01@cmu.ac.th')).toBeUndefined();
    });

    it('SEC-002 & SEC-003: ปฏิเสธการข้ามขั้นรหัสผ่าน (ไม่มี ticket / ticket ปลอม / ticket ของบัญชีอื่น)', async () => {
      const { agent: a } = await login(app, prisma, mail, 'a@cmu.ac.th');
      await a.post('/auth/password').send({ password: 'ValidPass#1' }).expect(200);
      const { agent: b } = await login(app, prisma, mail, 'b@cmu.ac.th');
      await b.post('/auth/password').send({ password: 'ValidPass#2' }).expect(200);
      await ageOtps(prisma);

      // รับ ticket ของ A
      const reqA = await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'a@cmu.ac.th', password: 'ValidPass#1' })
        .expect(200);
      const codeA = mail.lastCode('a@cmu.ac.th')!;

      // SEC-002: ส่ง OTP โดยไม่มี ticket หรือ ticket ปลอม → 403
      await request(app.getHttpServer())
        .post('/auth/otp/verify')
        .send({ email: 'a@cmu.ac.th', code: codeA })
        .expect(403);
      await request(app.getHttpServer())
        .post('/auth/otp/verify')
        .send({ email: 'a@cmu.ac.th', code: codeA, ticket: 'fake.jwt.ticket' })
        .expect(403);

      // SEC-003: เอา ticket ของ A ไปใช้กับบัญชี B → 403
      await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'b@cmu.ac.th', password: 'ValidPass#2' })
        .expect(200);
      const codeB = mail.lastCode('b@cmu.ac.th')!;
      await request(app.getHttpServer())
        .post('/auth/otp/verify')
        .send({ email: 'b@cmu.ac.th', code: codeB, ticket: reqA.body.ticket })
        .expect(403);
    });

    it('SEC-004 [VULNERABILITY CHECK]: /auth/otp/request ไม่ควรเปิดเผยว่าอีเมลใดมีบัญชีแล้ว (Account Enumeration)', async () => {
      const { agent } = await login(app, prisma, mail, 'exists@cmu.ac.th');
      await agent.post('/auth/password').send({ password: 'ValidPass#1' }).expect(200);
      await ageOtps(prisma);

      const resExisting = await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'exists@cmu.ac.th' })
        .expect(200);
      const resNew = await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'not-exists-999@cmu.ac.th' })
        .expect(200);

      // หากปลอดภัยจริง Response ควรเหมือนกันเพื่อกัน Account Enumeration
      expect(resExisting.body.needsPassword).toBe(resNew.body.needsPassword);
    });

    it('SEC-005: ปฏิเสธการเข้าถึง /me เมื่อไม่มี cookie หรือปลอม JWT payload เป็น ADMIN', async () => {
      await request(app.getHttpServer()).get('/me').expect(401);

      const fakePayload = Buffer.from(JSON.stringify({ sub: 'fake-id', role: 'ADMIN' })).toString('base64url');
      await request(app.getHttpServer())
        .get('/me')
        .set('Cookie', `${ACCESS_COOKIE}=eyJhbGciOiJIUzI1NiJ9.${fakePayload}.invalidsig`)
        .expect(401);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-02: Email Verification (OTP)
  // ════════════════════════════════════════════════════════════════
  describe('SEC-02 Email Verification', () => {
    it('SEC-006 & SEC-007: ปฏิเสธ OTP หมดอายุ และกันการใช้ OTP ซ้ำพร้อมกัน (Race Condition)', async () => {
      const s = request(app.getHttpServer());
      await s.post('/auth/otp/request').send({ email: 'otp@cmu.ac.th' }).expect(200);
      const code = mail.lastCode('otp@cmu.ac.th')!;

      // SEC-006: ทำให้ OTP หมดอายุ
      await prisma.emailOtp.updateMany({ data: { expiresAt: new Date(Date.now() - 1_000) } });
      await s.post('/auth/otp/verify').send({ email: 'otp@cmu.ac.th', code }).expect(400);

      // SEC-007: ขอใหม่แล้วยิงพร้อมกัน 3 คำขอ
      await ageOtps(prisma);
      await s.post('/auth/otp/request').send({ email: 'otp@cmu.ac.th' }).expect(200);
      const freshCode = mail.lastCode('otp@cmu.ac.th')!;

      const results = await Promise.all([
        s.post('/auth/otp/verify').send({ email: 'otp@cmu.ac.th', code: freshCode }),
        s.post('/auth/otp/verify').send({ email: 'otp@cmu.ac.th', code: freshCode }),
        s.post('/auth/otp/verify').send({ email: 'otp@cmu.ac.th', code: freshCode }),
      ]);
      const statuses = results.map((r) => r.status).sort();
      expect(statuses).toEqual([200, 400, 400]);
    });

    it('SEC-010: ปฏิเสธอีเมล มช. โดเมนปลอม และอีเมล มช. ที่ผูกกับบัญชีอื่นแล้ว', async () => {
      const a = await makeUser(app, { cmu: false });
      const b = await makeUser(app, { cmu: true });

      await a.agent.post('/me/cmu-email/request').send({ cmuEmail: 'evil@cmu.ac.th.evil.com' }).expect(400);
      await a.agent.post('/me/cmu-email/request').send({ cmuEmail: 'notcmu@gmail.com' }).expect(400);
      await a.agent.post('/me/cmu-email/request').send({ cmuEmail: b.user.cmuEmail }).expect(409);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-03: Password Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-03 Password Security', () => {
    it('SEC-011 & SEC-012: บังคับ Password Policy และเก็บแฮชแบบ scrypt (Unique Salt)', async () => {
      const a = await makeUser(app);
      const b = await makeUser(app);

      // Weak passwords → 400
      for (const weak of ['1234567', 'abcdefgh', 'Abcdefgh', 'Abcdefg1', `A1!${'a'.repeat(70)}`]) {
        await a.agent.post('/auth/password').send({ password: weak }).expect(400);
      }

      // ตั้งรหัสเดียวกันใน 2 บัญชี → hash ต้องไม่ซ้ำกัน
      await a.agent.post('/auth/password').send({ password: 'Tembo#2026' }).expect(200);
      await b.agent.post('/auth/password').send({ password: 'Tembo#2026' }).expect(200);

      const uA = await prisma.user.findUniqueOrThrow({ where: { id: a.user.id } });
      const uB = await prisma.user.findUniqueOrThrow({ where: { id: b.user.id } });
      expect(uA.passwordHash).toMatch(/^scrypt\$16384\$8\$1\$/);
      expect(uA.passwordHash).not.toBe(uB.passwordHash);
    });

    it('SEC-013 & SEC-014: ล็อกบัญชีเมื่อใส่รหัสผิด 5 ครั้ง และต้องยืนยันรหัสเดิมตอนเปลี่ยนรหัส', async () => {
      const { agent } = await login(app, prisma, mail, 'lock@cmu.ac.th');
      await agent.post('/auth/password').send({ password: 'Tembo#2026' }).expect(200);

      // SEC-014: เปลี่ยนรหัสโดยไม่ใส่ currentPassword → 400
      await agent.post('/auth/password').send({ password: 'NewPass#2026' }).expect(400);

      // SEC-013: ใส่รหัสผิด 5 ครั้ง → ครั้งที่ 6 รหัสถูกก็ต้องโดน 429
      for (let i = 0; i < 5; i++) {
        await request(app.getHttpServer())
          .post('/auth/otp/request')
          .send({ email: 'lock@cmu.ac.th', password: 'Wrong#2026' })
          .expect(401);
      }
      await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'lock@cmu.ac.th', password: 'Tembo#2026' })
        .expect(429);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-04: Session Management
  // ════════════════════════════════════════════════════════════════
  describe('SEC-04 Session Management', () => {
    it('SEC-015 & SEC-017 [VULNERABILITY CHECK]: ตรวจ HttpOnly cookie และทดสอบการใช้ Access Token หลัง Logout', async () => {
      const { agent, res } = await login(app, prisma, mail, 'sess@cmu.ac.th');
      const setCookie = ([] as string[]).concat(res.headers['set-cookie'] ?? []).join(';');
      expect(setCookie).toMatch(/tembo_at=.*HttpOnly/);
      expect(setCookie).toMatch(/tembo_rt=.*HttpOnly/);

      const at = cookieOf(res, ACCESS_COOKIE)!;
      const rt = cookieOf(res, REFRESH_COOKIE)!;

      await agent.post('/auth/logout').expect(200);

      // Refresh token ต้องใช้ไม่ได้ทันที → 401
      await request(app.getHttpServer()).post('/auth/refresh').set('Cookie', rt).expect(401);

      // [VULNERABILITY CHECK] Access token หลัง Logout ควรใช้ไม่ได้ (401)
      await request(app.getHttpServer()).get('/me').set('Cookie', at).expect(401);
    });

    it('SEC-018 [VULNERABILITY CHECK]: เปลี่ยนรหัสผ่านแล้ว Session บนเครื่องอื่นต้องถูกยกเลิก', async () => {
      const dev1 = await login(app, prisma, mail, 'multi@cmu.ac.th');
      await dev1.agent.post('/auth/password').send({ password: 'OldPass#2026' }).expect(200);
      await ageOtps(prisma);

      // เครื่องที่ 2 ล็อกอิน
      const r2 = await request(app.getHttpServer())
        .post('/auth/otp/request')
        .send({ email: 'multi@cmu.ac.th', password: 'OldPass#2026' })
        .expect(200);
      const dev2Agent = request.agent(app.getHttpServer());
      const v2 = await dev2Agent
        .post('/auth/otp/verify')
        .send({ email: 'multi@cmu.ac.th', code: mail.lastCode('multi@cmu.ac.th')!, ticket: r2.body.ticket })
        .expect(200);
      const rt2 = cookieOf(v2, REFRESH_COOKIE)!;

      // เครื่องที่ 1 เปลี่ยนรหัสผ่าน
      await dev1.agent
        .post('/auth/password')
        .send({ currentPassword: 'OldPass#2026', password: 'NewPass#2026' })
        .expect(200);

      // [VULNERABILITY CHECK] เครื่องที่ 2 ไม่ควร refresh ได้อีก (ควรได้ 401)
      await request(app.getHttpServer()).post('/auth/refresh').set('Cookie', rt2).expect(401);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-05: Authorization
  // ════════════════════════════════════════════════════════════════
  describe('SEC-05 Authorization', () => {
    it('SEC-019: ผู้ใช้ทั่วไปโพสต์กิจกรรม UNIVERSITY / FACULTY ไม่ได้', async () => {
      const member = await makeUser(app, { balance: 500 });
      const baseEvent = {
        title: 'Unauthorized Official Event',
        description: 'Testing category authorization for official posts',
        hostName: 'Test Club',
        location: 'CMU',
        startsAt: future(24),
        endsAt: future(26),
        capacity: 50,
        rewardPerCheckIn: 0,
        rewardSlots: 0,
      };
      await member.agent.post('/events').send({ ...baseEvent, category: 'UNIVERSITY' }).expect(403);
      await member.agent.post('/events').send({ ...baseEvent, category: 'FACULTY' }).expect(403);
    });

    it('SEC-021 [VULNERABILITY CHECK]: ผู้ใช้ที่ยังไม่ยืนยัน มช. ไม่ควรส่งคำขอแชทหรือคำขอเป็นเพื่อนได้', async () => {
      const unverified = await makeUser(app, { cmu: false });
      const victim = await makeUser(app, { cmu: true });

      const chatRes = await unverified.agent.post('/chat/requests').send({ userId: victim.user.id });
      const friendRes = await unverified.agent.post('/society/requests').send({ userId: victim.user.id });

      expect(chatRes.status).toBe(403);
      expect(friendRes.status).toBe(403);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-06 & SEC-07: Profile Privacy, IDOR & Mass Assignment
  // ════════════════════════════════════════════════════════════════
  describe('SEC-06 & SEC-07 Profile Privacy & User Data', () => {
    it('SEC-023 & SEC-027: ป้องกันข้อมูลอ่อนไหวรั่วไหล และป้องกัน Mass Assignment ใน PATCH /me/profile', async () => {
      const a = await makeUser(app, { balance: 100 });
      const b = await makeUser(app, { balance: 500, name: 'Victim B' });

      // SEC-027: Mass Assignment
      await a.agent
        .patch('/me/profile')
        .send({
          displayName: 'Hacker A',
          faculty: 'วิศวกรรมศาสตร์',
          studyYear: 4,
          role: 'ADMIN',
          balance: 999999,
          canPostUniversity: true,
        })
        .expect(200);
      const me = await a.agent.get('/me').expect(200);
      expect(me.body.role).toBe('MEMBER');
      expect(me.body.balance).toBe(100);
      expect(me.body.canPostUniversity).toBe(false);

      // SEC-023: โปรไฟล์สาธารณะของ B ต้องไม่มี email / passwordHash / balance
      const pub = await a.agent.get(`/society/users/${b.user.id}`).expect(200);
      expect(pub.body.email).toBeUndefined();
      expect(pub.body.cmuEmail).toBeUndefined();
      expect(pub.body.passwordHash).toBeUndefined();
      expect(pub.body.balance).toBeUndefined();
    });

    it('SEC-024 & SEC-025 [VULNERABILITY CHECK]: ผู้ใช้ที่ปิด discoverable=false ไม่ควรถูกค้นหาเจอในแชทหรือถูกเปิดโปรไฟล์ตรง ๆ', async () => {
      const a = await makeUser(app);
      const b = await makeUser(app, { name: 'Hidden Secret User' });
      await prisma.user.update({ where: { id: b.user.id }, data: { discoverable: false } });

      // Society people กรอง discoverable ถูกต้อง
      const socSearch = await a.agent.get('/society/people').query({ q: 'Hidden Secret' }).expect(200);
      expect(socSearch.body.find((u: { id: string }) => u.id === b.user.id)).toBeUndefined();

      // [VULNERABILITY CHECK] Chat search ไม่ได้กรอง discoverable
      const chatSearch = await a.agent.get('/chat/users').query({ q: b.user.cmuEmail }).expect(200);
      expect(chatSearch.body.find((u: { id: string }) => u.id === b.user.id)).toBeUndefined();

      // [VULNERABILITY CHECK] เข้าดูโปรไฟล์ Society ตรง ๆ ด้วย userId
      await a.agent.get(`/society/users/${b.user.id}`).expect(404);
    });

    it('SEC-028: IDOR — ผู้ใช้ A ไม่สามารถแก้ไข ปิด หรือดูผลแบบสอบถามของ B ได้', async () => {
      const a = await makeUser(app, { balance: 200 });
      const b = await makeUser(app, { balance: 500 });

      const s = await b.agent
        .post('/surveys')
        .send({
          title: 'Victim Survey',
          mode: 'IN_APP',
          rewardMode: 'EQUAL',
          rewardPerResponse: 10,
          quota: 5,
          ownerContribution: 50,
          closesAt: future(48),
          questions: [{ type: 'TEXT', title: 'Comment', required: true }],
        })
        .expect(201);

      await a.agent.patch(`/surveys/${s.body.id}`).send({ title: 'Hacked' }).expect(403);
      await a.agent.post(`/surveys/${s.body.id}/close`).expect(403);
      await a.agent.get(`/surveys/${s.body.id}/results`).expect(403);
      await a.agent.get(`/surveys/${s.body.id}/results.csv`).expect(403);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-08 & SEC-09: Survey Security & Coin / Ledger Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-08 & SEC-09 Survey & Coin Security', () => {
    it('SEC-032 & SEC-033: ป้องกันการตอบ Survey ซ้ำแบบ Race Condition และห้ามเจ้าของตอบเอง', async () => {
      const owner = await makeUser(app, { balance: 500 });
      const responder = await makeUser(app, { balance: 100 });

      const created = await owner.agent
        .post('/surveys')
        .send({
          title: 'Race Survey',
          mode: 'IN_APP',
          rewardMode: 'EQUAL',
          rewardPerResponse: 20,
          quota: 5,
          ownerContribution: 100,
          closesAt: future(48),
          questions: [{ type: 'TEXT', title: 'Q1', required: true }],
        })
        .expect(201);

      const form = await responder.agent.get(`/surveys/${created.body.id}/form`).expect(200);
      const qid = form.body.questions[0].id;

      // SEC-033: เจ้าของตอบเองไม่ได้
      await owner.agent.post(`/surveys/${created.body.id}/responses`).send({ answers: { [qid]: 'self' } }).expect(400);

      // SEC-032: ยิงพร้อมกัน 5 คำขอ → ผ่านได้แค่ 1
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          responder.agent.post(`/surveys/${created.body.id}/responses`).send({ answers: { [qid]: 'hi' } }),
        ),
      );
      expect(results.filter((r) => r.status === 200).length).toBe(1);
      expect(results.filter((r) => r.status === 409).length).toBe(4);
      expect(await balanceOf(prisma, responder.wallet.id)).toBe(120);
      await assertLedgerInvariant(prisma);
    });

    it('SEC-035 & SEC-036: ป้องกัน Webhook Secret รั่วไหล และปฏิเสธ Webhook ปลอม', async () => {
      const owner = await makeUser(app, { balance: 500 });
      const other = await makeUser(app, { balance: 100 });

      const s = await owner.agent
        .post('/surveys')
        .send({
          title: 'Script External Survey',
          mode: 'EXTERNAL',
          externalVerify: 'SCRIPT',
          externalUrl: 'https://docs.google.com/forms/d/e/1FAIpQLSeTest/viewform',
          externalQuestionCount: 5,
          rewardMode: 'EQUAL',
          rewardPerResponse: 10,
          quota: 5,
          ownerContribution: 50,
          closesAt: future(48),
        })
        .expect(201);

      // SEC-036: คนอื่นต้องไม่เห็น webhookSecret
      const detailOther = await other.agent.get(`/surveys/${s.body.id}`).expect(200);
      expect(detailOther.body.script).toBeNull();
      expect(detailOther.body.completionCode).toBeNull();

      // SEC-035: ยิง webhook ด้วย secret ผิด → 403
      await request(app.getHttpServer())
        .post(`/hooks/forms/${s.body.id}`)
        .send({ secret: 'wrong-secret', codes: ['TB12345678'] })
        .expect(403);
    });

    it('SEC-037, SEC-038, SEC-039 & SEC-040: ป้องกันเสก Coin, ค่าติดลบ, Double-Spending และตรวจ Ledger Invariant', async () => {
      const attacker = await makeUser(app, { balance: 100 });
      const owner = await makeUser(app, { balance: 500 });

      // SEC-037: Member เรียก /admin/coins/grant → 403
      await attacker.agent
        .post('/admin/coins/grant')
        .send({ email: attacker.user.email, amount: 1000, memo: 'hack' })
        .expect(403);

      const s = await owner.agent
        .post('/surveys')
        .send({
          title: 'Sponsor Target',
          mode: 'IN_APP',
          rewardMode: 'EQUAL',
          rewardPerResponse: 10,
          quota: 50,
          ownerContribution: 10,
          closesAt: future(48),
          questions: [{ type: 'TEXT', title: 'Q1', required: true }],
        })
        .expect(201);

      // SEC-038: ค่าติดลบ / 0 → 400
      await attacker.agent.post(`/surveys/${s.body.id}/sponsor`).send({ amount: -50 }).expect(400);
      await attacker.agent.post(`/surveys/${s.body.id}/sponsor`).send({ amount: 0 }).expect(400);

      // SEC-039: Double-Spending Race Condition (มี 100 เหรียญ ยิง sponsor 100 พร้อมกัน 4 ครั้ง)
      const race = await Promise.all(
        Array.from({ length: 4 }, () => attacker.agent.post(`/surveys/${s.body.id}/sponsor`).send({ amount: 100 })),
      );
      expect(race.filter((r) => r.status === 200).length).toBe(1);
      expect(race.filter((r) => r.status === 400).length).toBe(3);
      expect(await balanceOf(prisma, attacker.wallet.id)).toBe(0);

      // SEC-040: Double-entry ledger sum = 0
      await assertLedgerInvariant(prisma);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-10 & SEC-16: Payment, Slip Privacy & File Upload Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-10 & SEC-16 Payment & File Upload Security', () => {
    it('SEC-061, SEC-064 & SEC-041: ปฏิเสธไฟล์ SVG ปลอม, ซ่อนรูปสลิปจากคนอื่น, และห้ามใช้สลิปซ้ำ/สลิปคนอื่น', async () => {
      const a = await makeUser(app);
      const b = await makeUser(app);
      const admin = await makeUser(app, { role: 'ADMIN' });

      // SEC-061: อัปโหลด SVG ปลอมเป็น JPEG → 400
      const fakeSvg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
      await a.agent.post('/images').set('Content-Type', 'image/jpeg').send(fakeSvg).expect(400);

      // อัปโหลดสลิปจริงของ B
      const validPng = await sharp({ create: { width: 100, height: 100, channels: 3, background: { r: 255, g: 0, b: 0 } } })
        .png()
        .toBuffer();
      const slipRes = await b.agent.post('/images?kind=slip').set('Content-Type', 'image/png').send(validPng).expect(201);
      const slipId = slipRes.body.id;

      // SEC-064: คนอื่นและคนไม่ล็อกอินต้องดูสลิปไม่ได้ (404), เจ้าของและ Admin ดูได้ (200)
      await request(app.getHttpServer()).get(`/images/${slipId}`).expect(404);
      await a.agent.get(`/images/${slipId}`).expect(404);
      const okOwner = await b.agent.get(`/images/${slipId}`).expect(200);
      expect(okOwner.headers['x-content-type-options']).toBe('nosniff');
      expect(okOwner.headers['content-type']).toBe('image/webp');
      await admin.agent.get(`/images/${slipId}`).expect(200);

      // SEC-041: A พยายามเอาสลิปของ B ไปแจ้งเติมเหรียญ → 400
      await a.agent
        .post('/topups')
        .send({ coins: 100, paidAt: new Date(Date.now() - 60_000).toISOString(), slipImageId: slipId })
        .expect(400);

      // B ส่งสลิปตัวเองครั้งแรกผ่าน ครั้งที่สองต้องโดน 400 (ห้ามใช้ซ้ำ)
      await b.agent
        .post('/topups')
        .send({ coins: 100, paidAt: new Date(Date.now() - 60_000).toISOString(), slipImageId: slipId })
        .expect(201);
      await b.agent
        .post('/topups')
        .send({ coins: 100, paidAt: new Date(Date.now() - 60_000).toISOString(), slipImageId: slipId })
        .expect(400);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-12: QR Check-in Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-12 QR Security', () => {
    it('SEC-049 & SEC-050: ห้ามคนอื่นดูรหัส QR, ปฏิเสธรหัสปลอม และป้องกันเช็กอินซ้ำ (Race Condition)', async () => {
      const org = await makeUser(app, { balance: 500 });
      const attendee = await makeUser(app, { balance: 100 });
      const admin = await makeUser(app, { role: 'ADMIN' });

      const ev = await org.agent
        .post('/events')
        .send({
          title: 'QR Event',
          description: 'Event for testing QR check-in security',
          hostName: 'Club',
          category: 'CLUB',
          location: 'CMU',
          startsAt: future(2),
          endsAt: future(4),
          capacity: 10,
          rewardPerCheckIn: 25,
          rewardSlots: 5,
        })
        .expect(201);

      await admin.agent.post(`/admin/events/${ev.body.id}/review`).send({ approve: true }).expect(200);
      await attendee.agent.post(`/events/${ev.body.id}/register`).expect(200);

      // เลื่อนเวลาเริ่มงานมาเป็นตอนนี้เพื่อให้เปิดหน้าต่างเช็กอิน
      await prisma.event.update({
        where: { id: ev.body.id },
        data: { startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + 3_600_000) },
      });

      // SEC-049: ผู้เข้าร่วมดูรหัสเช็กอินไม่ได้ → 403
      await attendee.agent.get(`/events/${ev.body.id}/checkin-code`).expect(403);

      // ผู้จัดเปิดรหัสเช็กอินได้
      const qr = await org.agent.get(`/events/${ev.body.id}/checkin-code`).expect(200);

      // SEC-050: รหัสปลอม → 400
      await attendee.agent.post(`/events/${ev.body.id}/checkin`).send({ code: 'WRONG1' }).expect(400);

      // SEC-050: เช็กอินด้วยรหัสจริงพร้อมกัน 3 คำขอ → ผ่านแค่ 1 ได้ Coin ครั้งเดียว
      const race = await Promise.all(
        Array.from({ length: 3 }, () => attendee.agent.post(`/events/${ev.body.id}/checkin`).send({ code: qr.body.code })),
      );
      expect(race.filter((r) => r.status === 200).length).toBe(1);
      expect(race.filter((r) => r.status === 409).length).toBe(2);
      expect(await balanceOf(prisma, attendee.wallet.id)).toBe(125);
      await assertLedgerInvariant(prisma);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-13: Chat Privacy
  // ════════════════════════════════════════════════════════════════
  describe('SEC-13 Chat Privacy', () => {
    it('SEC-051 & SEC-052: ป้องกันบุคคลที่ 3 เข้าถึงห้องแชท และป้องกันการส่งข้อความก่อนรับคำขอหรือหลังถูกบล็อก', async () => {
      const a = await makeUser(app);
      const b = await makeUser(app);
      const outsider = await makeUser(app);

      const req = await a.agent.post('/chat/requests').send({ userId: b.user.id, intro: 'Hi' }).expect(200);
      const cid = req.body.id;

      // SEC-052: ส่งข้อความก่อน B รับคำขอ → 403, A กดรับเอง → 400
      await a.agent.post(`/chat/${cid}/messages`).send({ body: 'early', clientId: 'client-msg-01' }).expect(403);
      await a.agent.post(`/chat/${cid}/accept`).expect(400);

      // B รับคำขอ
      await b.agent.post(`/chat/${cid}/accept`).expect(200);
      await a.agent.post(`/chat/${cid}/messages`).send({ body: 'secret msg', clientId: 'client-msg-02' }).expect(200);

      // SEC-051: Outsider อ่าน/ส่งข้อความในห้องไม่ได้ → 404
      await outsider.agent.get(`/chat/${cid}`).expect(404);
      await outsider.agent.post(`/chat/${cid}/messages`).send({ body: 'spy', clientId: 'client-msg-03' }).expect(404);

      // B บล็อก A → A ส่งข้อความไม่ได้ (403) และดูโปรไฟล์ B ไม่ได้ (404)
      await b.agent.post(`/chat/users/${a.user.id}/block`).expect(200);
      await a.agent.post(`/chat/${cid}/messages`).send({ body: 'blocked', clientId: 'client-msg-04' }).expect(403);
      await a.agent.get(`/chat/users/${b.user.id}`).expect(404);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-14: Input Security (SQLi, URL Injection, CSV Formula Injection)
  // ════════════════════════════════════════════════════════════════
  describe('SEC-14 Input Security', () => {
    it('SEC-054 & SEC-057: ป้องกัน SQL Injection และ URL Scheme Injection (javascript:)', async () => {
      const a = await makeUser(app, { balance: 500 });

      // SEC-054: SQLi ใน query ค้นหา
      await a.agent.get('/society/people').query({ q: "' OR '1'='1' --" }).expect(200);
      await a.agent.get('/society/people').query({ q: "'; DROP TABLE \"User\"; --" }).expect(200);

      // SEC-057: javascript: URL ใน External Survey → 400
      await a.agent
        .post('/surveys')
        .send({
          title: 'Evil URL Survey',
          mode: 'EXTERNAL',
          externalVerify: 'CODE',
          externalUrl: 'javascript:alert(1)',
          externalQuestionCount: 3,
          rewardMode: 'EQUAL',
          rewardPerResponse: 10,
          quota: 5,
          ownerContribution: 50,
          closesAt: future(48),
        })
        .expect(400);
    });

    it('SEC-056 [VULNERABILITY CHECK]: ส่งออก CSV ต้องป้องกัน CSV Formula Injection (=HYPERLINK)', async () => {
      const owner = await makeUser(app, { balance: 500 });
      const responder = await makeUser(app);

      const s = await owner.agent
        .post('/surveys')
        .send({
          title: 'CSV Injection Test',
          mode: 'IN_APP',
          rewardMode: 'EQUAL',
          rewardPerResponse: 10,
          quota: 5,
          ownerContribution: 50,
          closesAt: future(48),
          questions: [{ type: 'TEXT', title: 'Feedback', required: true }],
        })
        .expect(201);

      const form = await responder.agent.get(`/surveys/${s.body.id}/form`).expect(200);
      const qid = form.body.questions[0].id;
      await responder.agent
        .post(`/surveys/${s.body.id}/responses`)
        .send({ answers: { [qid]: '=HYPERLINK("http://evil.com","Click")' } })
        .expect(200);

      const csv = await owner.agent.get(`/surveys/${s.body.id}/results.csv`).expect(200);
      // [VULNERABILITY CHECK] ค่าใน CSV ไม่ควรขึ้นต้นด้วย =HYPERLINK ตรง ๆ (ควรถูก neutralize เช่น '=HYPERLINK)
      expect(csv.text).not.toMatch(/,"?=HYPERLINK/);
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-15: Admin Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-15 Admin Security', () => {
    it('SEC-058 & SEC-059: ปฏิเสธผู้ใช้ทั่วไป (403) และผู้ใช้ไม่ล็อกอิน (401) ใน Admin Endpoints ทั้งหมด', async () => {
      const member = await makeUser(app, { role: 'MEMBER' });
      const adminEndpoints: Array<[method: 'get' | 'post' | 'put', path: string]> = [
        ['get', '/admin/summary'],
        ['get', '/admin/topups'],
        ['post', '/admin/coins/grant'],
        ['get', '/admin/events'],
        ['get', '/admin/subsidies'],
        ['get', '/admin/policy/settings'],
        ['get', '/admin/official-posters'],
        ['get', '/admin/rewards'],
        ['get', '/admin/tutor/disputes'],
        ['get', '/admin/reports'],
        ['get', '/admin/ads'],
      ];

      for (const [method, path] of adminEndpoints) {
        await request(app.getHttpServer())[method](path).expect(401);
        await member.agent[method](path).expect(403);
      }
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-17: Rate Limiting & CORS
  // ════════════════════════════════════════════════════════════════
  describe('SEC-17 Rate Limiting & CORS', () => {
    it('SEC-065 [VULNERABILITY CHECK]: ไม่ควรข้าม Rate Limit ได้ด้วยการปลอม sub ใน Cookie tembo_at', async () => {
      const statuses: number[] = [];
      for (let i = 1; i <= 25; i++) {
        const fakePayload = Buffer.from(JSON.stringify({ sub: `forged-user-${i}` })).toString('base64url');
        const res = await request(app.getHttpServer())
          .post('/auth/otp/request')
          .set('Cookie', `${ACCESS_COOKIE}=eyJhbGciOiJIUzI1NiJ9.${fakePayload}.bad_sig`)
          .send({ email: 'throttle-target@cmu.ac.th' });
        statuses.push(res.status);
      }
      // Limit ของ AuthController คือ 20 req/min → คำขอที่ 21-25 ต้องโดน 429
      expect(statuses).toContain(429);
    });

    it('SEC-066: CORS ปฏิเสธ Origin ที่ไม่ได้รับอนุญาต', async () => {
      const res = await request(app.getHttpServer())
        .get('/health')
        .set('Origin', 'https://evil.example.com')
        .expect(200);
      expect(res.headers['access-control-allow-origin']).toBeUndefined();
    });
  });

  // ════════════════════════════════════════════════════════════════
  // SEC-18: Rewards & Drafts Security
  // ════════════════════════════════════════════════════════════════
  describe('SEC-18 Rewards & Drafts Security', () => {
    it('SEC-068 & SEC-069: ตรวจ verifiedOnly, Race Condition สต็อกรางวัล และ IDOR ยกเลิกการแลกของคนอื่น', async () => {
      const admin = await makeUser(app, { role: 'ADMIN' });
      const unverified = await makeUser(app, { cmu: false, balance: 500 });
      const u1 = await makeUser(app, { cmu: true, balance: 500 });
      const u2 = await makeUser(app, { cmu: true, balance: 500 });

      const r = await admin.agent
        .post('/admin/rewards')
        .send({
          title: 'Limited Merch',
          description: 'Only 1 item',
          cost: 100,
          stock: 1,
          perUserLimit: 1,
          active: true,
          verifiedOnly: true,
        })
        .expect(201);

      // Unverified แลกไม่ได้ → 403
      await unverified.agent.post(`/rewards/${r.body.id}/redeem`).expect(403);

      // u1 และ u2 ยิงแลกพร้อมกันเมื่อ stock = 1 → สำเร็จแค่ 1 คน
      const race = await Promise.all([
        u1.agent.post(`/rewards/${r.body.id}/redeem`),
        u2.agent.post(`/rewards/${r.body.id}/redeem`),
      ]);
      const winner = race.find((x) => x.status === 200)!;
      const loser = race.find((x) => x.status === 400)!;
      expect(winner).toBeDefined();
      expect(loser).toBeDefined();

      // SEC-069: คนอื่นยกเลิกรายการแลกของผู้ชนะไม่ได้ → 404
      const otherAgent = winner === race[0] ? u2.agent : u1.agent;
      await otherAgent.post(`/rewards/redemptions/${winner.body.id}/cancel`).expect(404);
      await assertLedgerInvariant(prisma);
    });

    it('SEC-071: IDOR — ป้องกันการอ่าน/แก้/ลบ Draft ของผู้อื่น', async () => {
      const a = await makeUser(app);
      const b = await makeUser(app);

      const d = await b.agent
        .post('/survey-drafts')
        .send({ title: 'Secret Draft', stepsDone: 1, data: { title: 'Secret' } })
        .expect(201);

      await a.agent.get(`/survey-drafts/${d.body.id}`).expect(404);
      await a.agent.put(`/survey-drafts/${d.body.id}`).send({ title: 'Pwned', stepsDone: 1, data: {} }).expect(404);
      await a.agent.delete(`/survey-drafts/${d.body.id}`).expect(404);
    });
  });
});
