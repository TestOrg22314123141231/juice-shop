/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // Resolve the intended directory to an absolute path
    const baseDir = path.resolve('encryptionkeys/')
    // Resolve the requested file path to an absolute path
    const requestedPath = path.resolve(baseDir, file)

    // Validate that the resolved path is within the intended directory
    if (!requestedPath.startsWith(baseDir + path.sep)) {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    } else {
      res.sendFile(requestedPath)
    }
  }
}
