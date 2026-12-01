import { PrismaClient, Role } from '@prisma/client';
import * as argon2 from 'argon2';

async function main(): Promise<void> {
  const email = process.env.SEED_ADMIN_EMAIL;
  const password = process.env.SEED_ADMIN_PASSWORD;
  if (!email || !password) {
    throw new Error('SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD must be set');
  }
  const prisma = new PrismaClient();
  try {
    const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
    let org = await prisma.organization.findFirst({ where: { name: 'Default' } });
    if (!org) org = await prisma.organization.create({ data: { name: 'Default' } });
    await prisma.user.upsert({
      where: { email: email.toLowerCase() },
      update: { passwordHash, role: Role.admin },
      create: { email: email.toLowerCase(), passwordHash, role: Role.admin, organizationId: org.id },
    });
    console.log(`Seeded admin ${email.toLowerCase()}`);
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((e: unknown) => {
  console.error(e instanceof Error ? e.message : 'seed failed');
  process.exit(1);
});
