import { spawn } from 'node:child_process';
import { resolve } from 'node:path';

export async function runPrismaMigrations(): Promise<{ success: boolean; message: string }> {
  // Check if we are running in an environment with Prisma CLI available
  const dbUrl = process.env.DATABASE_URL;
  if (!dbUrl) {
    return { success: false, message: 'DATABASE_URL not set; skipping migration.' };
  }

  return new Promise((res) => {
    // Attempt prisma migrate deploy using node executable
    const child = spawn(
      process.execPath,
      [
        'node_modules/prisma/build/index.js',
        'migrate',
        'deploy',
        '--schema=backend/prisma/schema.prisma',
      ],
      {
        stdio: 'pipe',
        env: process.env,
      }
    );

    let output = '';
    child.stdout?.on('data', (d) => { output += d.toString(); });
    child.stderr?.on('data', (d) => { output += d.toString(); });

    child.on('close', (code) => {
      if (code === 0) {
        res({ success: true, message: output });
      } else {
        res({ success: false, message: `Migration exited with code ${code}: ${output}` });
      }
    });

    child.on('error', (err) => {
      res({ success: false, message: `Could not launch migration process: ${err.message}` });
    });
  });
}
