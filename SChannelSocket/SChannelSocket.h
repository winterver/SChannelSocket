#pragma once
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <winsock2.h>
#include <security.h>
#include <tchar.h>

class SChannelSocket
{
public:
    SChannelSocket();
    virtual ~SChannelSocket();
    SChannelSocket(SChannelSocket&) = delete;
    SChannelSocket(SChannelSocket&&) = delete;

    // Perfroms a TLS handshake on connected rawsocket.
    // On error, rawsocket becomes unusable. If you want
    //  to retry, re-call with a new connected rawsocket.
    //  exception: error -3 does not make it unusable.
    virtual int Connect(SOCKET rawsocket, LPCTSTR hostname);
    virtual void Disconnect();

    // returns 0 on success, negative on error. all data are sent on success
    virtual int Send(const void* buffer, int size);

    // blocks & reads up to size bytes, returns amount of bytes received on success (<= size)
    // returns 0 on disconnect or negative value on error
    virtual int Receive(void* buffer, int size);

private:
    SOCKET m_Socket = INVALID_SOCKET;
    CredHandle m_Handle = { };
    CtxtHandle m_Context = { };
    SecPkgContext_StreamSizes m_Sizes = { };

    static constexpr int INCOMING_SIZE = 16384 + 512;

    char* m_Incoming = nullptr;
    int m_Received = 0;       // byte count in incoming buffer
    int m_Used = 0;           // byte count of decrypted ciphertext
    int m_Available = 0;      // byte count of available plaintext
    char* m_Decrypted = 0;    // points to incoming buffer where data is decrypted inplace
};

