/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // Resolve absolute paths to prevent path traversal
    const logsDir = path.resolve('logs/')
    const requestedFile = path.resolve(logsDir, file)

    // Verify the resolved path is within the logs directory
    if (!requestedFile.startsWith(logsDir + path.sep)) {
      res.status(403)
      next(new Error('Access denied'))
    } else {
      res.sendFile(requestedFile)
    }
  }
}
