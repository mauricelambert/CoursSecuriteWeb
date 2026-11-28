#!/usr/bin/env python3
# -*- coding: utf-8 -*-

###################
#    This file implements the soluce for the challenge 7
#    Copyright (C) 2026  Maurice Lambert

#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.

#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.

#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <https://www.gnu.org/licenses/>.
##################

from socket import socket
s = socket()
s.connect(("127.0.0.1", 8080))
s.sendall(b'''FLAG /challenge4 HTTP/1.1\r
Host: flag.local\r
\r
''')
s.recv(8192)
s.close()

s = socket()
s.connect(("127.0.0.1", 8080))
s.sendall(b'''GET /\r
\r
''')
s.recv(8192)
s.close()