import { Module } from '@nestjs/common';
import { HealthController } from './modules/system/health.controller';

@Module({
  controllers: [HealthController],
})
export class AppModule {}
