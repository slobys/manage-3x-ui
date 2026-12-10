"""Reuse TLS connections for one authenticated HTTPS origin."""
from http.client import BadStatusLine, HTTPSConnection
from queue import Empty, Full, LifoQueue
from urllib.parse import urlsplit


class HTTPSPool:
    def __init__(self, host, port, context, timeout, cookies, *, verify_peer=None):
        self.host, self.port = host.casefold(), port
        self.context, self.timeout = context, timeout
        self.cookies, self.verify_peer = cookies, verify_peer
        self.idle = LifoQueue(maxsize=4)

    def close(self):
        while True:
            try:
                self.idle.get_nowait().close()
            except Empty:
                return

    def read(self, request, limit, *, retry_read=False, auth=True):
        url = urlsplit(request.full_url)
        if url.scheme!="https" or url.hostname!=self.host or (url.port or 443)!=self.port:
            raise ValueError("HTTPS origin changed")
        target=(url.path or "/")+("?" + url.query if url.query else "")
        if auth:
            self.cookies.add_cookie_header(request)
        return self._exchange(request,target,limit,retry_read,auth)

    def _exchange(self, request, target, limit, retry_read, auth):
        try:
            connection = self.idle.get_nowait()
        except Empty:
            connection = None
        reused = connection is not None
        if not reused:
            connection=HTTPSConnection(self.host,self.port,context=self.context,timeout=self.timeout)
        keep=False
        try:
            if not reused:
                connection.connect()
                if self.verify_peer:
                    self.verify_peer(connection.sock)
                # The peer must be checked by this pool whenever a fresh socket is opened.
                connection.auto_open=False
            connection.request(request.get_method(),target,body=request.data,headers=dict(request.header_items()))
            with connection.getresponse() as response:
                data=response.read(limit+1)
                if len(data)>limit:
                    raise ValueError("HTTPS response too large")
                if auth:
                    self.cookies.extract_cookies(response,request)
                keep=not response.will_close and connection.sock is not None
                return response.status,response.getheader("Location"),data
        except (ConnectionError,TimeoutError,BadStatusLine):
            if not reused or not retry_read:
                raise
        finally:
            if keep:
                try:
                    self.idle.put_nowait(connection)
                except Full:
                    connection.close()
            else:
                connection.close()
        return self._exchange(request,target,limit,False,auth)
