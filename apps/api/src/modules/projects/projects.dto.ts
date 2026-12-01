import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsEnum,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';

export enum ProjectStatusDto {
  active = 'active',
  inactive = 'inactive',
}

export class CreateProjectDto {
  @IsString() @MinLength(2) @MaxLength(120)
  name!: string;

  @IsOptional() @IsString() @MaxLength(2000)
  description?: string;

  @IsString() @MaxLength(40)
  environment!: string;

  @IsOptional() @IsArray() @ArrayMaxSize(100)
  @IsString({ each: true }) @Matches(/^\//, { each: true, message: 'excluded paths must start with /' })
  excludedPaths?: string[];
}

export class UpdateProjectDto {
  @IsOptional() @IsString() @MinLength(2) @MaxLength(120)
  name?: string;

  @IsOptional() @IsString() @MaxLength(2000)
  description?: string;

  @IsOptional() @IsString() @MaxLength(40)
  environment?: string;

  @IsOptional() @IsEnum(ProjectStatusDto)
  status?: ProjectStatusDto;

  @IsOptional() @IsArray() @ArrayMaxSize(100)
  @IsString({ each: true }) @Matches(/^\//, { each: true, message: 'excluded paths must start with /' })
  excludedPaths?: string[];
}

export class CreateScopeDto {
  /** Host exacto o comodin "*.ejemplo.com". */
  @IsString() @MaxLength(253)
  @Matches(/^(\*\.)?[a-z0-9.-]+$/i, { message: 'hostPattern must be a host or *.host' })
  hostPattern!: string;

  /** Solo para laboratorio local explicito. */
  @IsOptional() @IsBoolean()
  allowPrivate?: boolean;
}

export class CreateAssetDto {
  @IsString() @MaxLength(2048)
  baseUrl!: string;
}
