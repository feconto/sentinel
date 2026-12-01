import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { PrismaRefreshTokenRepo, PrismaUsersRepo } from './auth.prisma-repo';
import { REFRESH_TOKEN_REPO, USERS_REPO } from './auth.repos';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { JwtAuthGuard } from './jwt-auth.guard';
import { PasswordService } from './password.service';
import { RolesGuard } from './roles.guard';
import { TokenService } from './token.service';

function accessSecret(): string {
  const s = process.env.JWT_ACCESS_SECRET;
  if (!s || s.length < 32) throw new Error('JWT_ACCESS_SECRET must be set (min 32 chars)');
  return s;
}

@Module({
  imports: [JwtModule.registerAsync({ useFactory: () => ({ secret: accessSecret() }) })],
  controllers: [AuthController],
  providers: [
    AuthService,
    PasswordService,
    TokenService,
    JwtAuthGuard,
    RolesGuard,
    { provide: USERS_REPO, useClass: PrismaUsersRepo },
    { provide: REFRESH_TOKEN_REPO, useClass: PrismaRefreshTokenRepo },
  ],
  exports: [AuthService, PasswordService, TokenService, JwtAuthGuard, RolesGuard],
})
export class AuthModule {}
