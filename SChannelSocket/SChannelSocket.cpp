#include "SChannelSocket.h"
#include <schannel.h>
#include <memory>
#include <cassert>
#include <iostream>

SChannelSocket::SChannelSocket() = default;
SChannelSocket::~SChannelSocket() = default;

std::unique_ptr<SChannelSocket> SChannelSocket::Create(SOCKET rawsocket, LPCTSTR hostname, int* error)
{
    auto ptr = std::make_unique<SChannelSocket>();
    int ret = ptr->Connect(rawsocket, hostname);
    if (error)
        *error = ret;
    if (ret < 0)
        return nullptr;
    return ptr;
}

int SChannelSocket::Connect(SOCKET rawsocket, LPCTSTR hostname)
{
    m_Socket = rawsocket;

    SCHANNEL_CRED cred = { };
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.dwFlags = SCH_USE_STRONG_CRYPTO        // use only strong crypto alogorithms
            | SCH_CRED_AUTO_CRED_VALIDATION     // automatically validate server certificate
            | SCH_CRED_NO_DEFAULT_CREDS;        // no client certificate authentication

    TCHAR unisp_name[] = UNISP_NAME;
    if (AcquireCredentialsHandle(NULL, unisp_name, SECPKG_CRED_OUTBOUND, NULL, &cred, NULL, NULL, &m_Handle, NULL) != SEC_E_OK)
    {
        return -3;
    }

    CtxtHandle* context = NULL;
    int result = 0;

    for (;;)
    {
        SecBuffer inbuffers[2] = { };
        inbuffers[0].BufferType = SECBUFFER_TOKEN;
        inbuffers[0].cbBuffer = m_Received;
        inbuffers[0].pvBuffer = m_Incoming;

        inbuffers[1].BufferType = SECBUFFER_EMPTY;

        SecBuffer outbuffer = { };
        outbuffer.BufferType = SECBUFFER_TOKEN;

        SecBufferDesc indesc = { SECBUFFER_VERSION, ARRAYSIZE(inbuffers), inbuffers };
        SecBufferDesc outdesc = { SECBUFFER_VERSION, 1, &outbuffer };

        DWORD flags = ISC_REQ_USE_SUPPLIED_CREDS
                | ISC_REQ_ALLOCATE_MEMORY
                | ISC_REQ_CONFIDENTIALITY
                | ISC_REQ_REPLAY_DETECT
                | ISC_REQ_SEQUENCE_DETECT
                | ISC_REQ_STREAM;

        SECURITY_STATUS sec = InitializeSecurityContext(
                &m_Handle,
                context,
                context ? NULL : (LPTSTR)hostname,
                flags,
                0,
                0,
                context ? &indesc : NULL,
                0,
                context ? NULL : &m_Context,
                &outdesc,
                &flags,
                NULL);

        context = &m_Context; 

        if (sec == SEC_I_CONTINUE_NEEDED)
        {
            // need to send data to server
            char* buffer = (char*)outbuffer.pvBuffer;
            int size = outbuffer.cbBuffer;

            while (size != 0)
            {
                int d = send(m_Socket, buffer, size, 0);
                if (d <= 0)
                    break;

                buffer += d;
                size -= d;
            }

            if (outbuffer.pvBuffer)
            {
                FreeContextBuffer(outbuffer.pvBuffer);
            }

            if (size != 0)
            {
                result = -4;
                break;
            }
        } 
        else if (sec == SEC_I_INCOMPLETE_CREDENTIALS)
        {
            // server asked for client certificate
            result = -5;
            break;
        }
        else if (sec == SEC_E_INCOMPLETE_MESSAGE)
        {
            // SEC_E_CERT_EXPIRED - certificate expired or revoked
            // SEC_E_WRONG_PRINCIPAL - bad hostname
            // SEC_E_UNTRUSTED_ROOT - cannot vertify CA chain
            // SEC_E_ILLEGAL_MESSAGE / SEC_E_ALGORITHM_MISMATCH - cannot negotiate crypto algorithms
            result = -6;
            break;
        }
        else if (sec == SEC_E_OK)
        {
            // tls handshake completed
            result = 0;
            break;
        }

        if (m_Received == sizeof(m_Incoming))
        {
            // server is sending too much data instead of proper handshake?
            result = -7;
            break;
        }

        if (inbuffers[1].BufferType == SECBUFFER_EXTRA)
        {
            // SECBUFFER_EXTRA means inbuffers[0] was not completely consumed.
            // nbytes of rest data are stored in inbuffers[1].cbBuffer.
            MoveMemory(m_Incoming, m_Incoming + m_Received - inbuffers[1].cbBuffer, inbuffers[1].cbBuffer);
            m_Received = inbuffers[1].cbBuffer;
        }
        else
        {
            m_Received = 0;
        }

        int r = recv(m_Socket, m_Incoming + m_Received, sizeof(m_Incoming) - m_Received, 0);
        if (r <= 0)
        {
            // server disconnected
            // or socket error
            result = -8;
            break;
        }
        m_Received += r;
    }

    // zero used fields, prepare for Recv()/Send()
    m_Received = 0;
    ZeroMemory(m_Incoming, sizeof(m_Incoming));

    if (result != 0)
    {
        DeleteSecurityContext(context);
        FreeCredentialsHandle(&m_Handle);
        return result;
    }

    QueryContextAttributes(context, SECPKG_ATTR_STREAM_SIZES, &m_Sizes);

    return 0;
}

void SChannelSocket::Disconnect()
{
    DWORD type = SCHANNEL_SHUTDOWN;

    SecBuffer inbuffer;
    inbuffer.BufferType = SECBUFFER_TOKEN;
    inbuffer.cbBuffer = sizeof(type);
    inbuffer.pvBuffer = &type;

    SecBufferDesc indesc = { SECBUFFER_VERSION, 1, &inbuffer };
    ApplyControlToken(&m_Context, &indesc);

    SecBuffer outbuffer;
    outbuffer.BufferType = SECBUFFER_TOKEN;

    SecBufferDesc outdesc = { SECBUFFER_VERSION, 1, &outbuffer };
    DWORD flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM;

    if (InitializeSecurityContext(&m_Handle, &m_Context, NULL, flags, 0, 0, &outdesc, 0, NULL, &outdesc, &flags, NULL) == SEC_E_OK)
    {
        char* buffer = (char*)outbuffer.pvBuffer;
        int size = outbuffer.cbBuffer;

        while (size != 0)
        {
            int d = send(m_Socket, buffer, size, 0);
            if (d <= 0)
                break;

            buffer += d;
            size -= d;
        }

        if (outbuffer.pvBuffer)
        {
            FreeContextBuffer(outbuffer.pvBuffer);
        }
    }

    DeleteSecurityContext(&m_Context);
    FreeCredentialsHandle(&m_Handle);
}

int SChannelSocket::Send(const void* buffer, int size)
{
    while (size != 0)
    {
        int use = min(size, m_Sizes.cbMaximumMessage);

        auto wbuffer = std::make_unique<char[]>(sizeof(m_Incoming));
        assert(m_Sizes.cbHeader + m_Sizes.cbMaximumMessage + m_Sizes.cbTrailer <= sizeof(m_Incoming));

        SecBuffer buffers[3];
        buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
        buffers[0].pvBuffer = wbuffer.get();
        buffers[0].cbBuffer = m_Sizes.cbHeader;
        buffers[1].BufferType = SECBUFFER_DATA;
        buffers[1].pvBuffer = wbuffer.get() + m_Sizes.cbHeader;
        buffers[1].cbBuffer = use;
        buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
        buffers[2].pvBuffer = wbuffer.get() + m_Sizes.cbHeader + use;
        buffers[2].cbBuffer = m_Sizes.cbTrailer;

        CopyMemory(buffers[1].pvBuffer, buffer, use);

        SecBufferDesc desc = { SECBUFFER_VERSION, ARRAYSIZE(buffers), buffers };
        SECURITY_STATUS sec = EncryptMessage(&m_Context, 0, &desc, 0);
        if (sec != SEC_E_OK)
        {
            // this should not happen, but just in case check it
            return -1;
        }

        int total = buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer;
        int sent = 0;
        while (sent != total)
        {
            int d = send(m_Socket, wbuffer.get() + sent, total - sent, 0);
            if (d <= 0)
            {
                // error sending data to socket, or server disconnected
                return -1;
            }
            sent += d;
        }

        buffer = (char*)buffer + use;
        size -= use;
    }

    return 0;
}

int SChannelSocket::Receive(void* buffer, int size)
{
    int result = 0;

    while (size != 0)
    {
        if (m_Decrypted)
        {
            // if there is decrypted data available, then use it as much as possible
            int use = min(size, m_Available);
            CopyMemory(buffer, m_Decrypted, use);
            buffer = (char*)buffer + use;
            size -= use;
            result += use;

            if (use == m_Available)
            {
                // all decrypted data is used, remove ciphertext from incoming buffer so next time it starts from beginning
                MoveMemory(m_Incoming, m_Incoming + m_Used, m_Received - m_Used);
                m_Received -= m_Used;
                m_Used = 0;
                m_Available = 0;
                m_Decrypted = NULL;
            }
            else
            {
                m_Available -= use;
                m_Decrypted += use;
            }
        }
        else
        {
            // if any ciphertext data available then try to decrypt it
            if (m_Received != 0)
            {
                SecBuffer buffers[4];
                assert(m_Sizes.cBuffers == ARRAYSIZE(buffers));

                buffers[0].BufferType = SECBUFFER_DATA;
                buffers[0].pvBuffer = m_Incoming;
                buffers[0].cbBuffer = m_Received;
                buffers[1].BufferType = SECBUFFER_EMPTY;
                buffers[2].BufferType = SECBUFFER_EMPTY;
                buffers[3].BufferType = SECBUFFER_EMPTY;

                SecBufferDesc desc = { SECBUFFER_VERSION, ARRAYSIZE(buffers), buffers };

                SECURITY_STATUS sec = DecryptMessage(&m_Context, &desc, 0, NULL);
                if (sec == SEC_E_OK)
                {
                    assert(buffers[0].BufferType == SECBUFFER_STREAM_HEADER);
                    assert(buffers[1].BufferType == SECBUFFER_DATA);
                    assert(buffers[2].BufferType == SECBUFFER_STREAM_TRAILER);

                    m_Available = buffers[1].cbBuffer;
                    m_Decrypted = (char*)buffers[1].pvBuffer;
                    m_Used = m_Received - (buffers[3].BufferType == SECBUFFER_EXTRA ? buffers[3].cbBuffer : 0);

                    // data is now decrypted, go back to beginning of loop to copy memory to output buffer
                    continue;
                }
                else if (sec == SEC_I_CONTEXT_EXPIRED)
                {
                    // server closed TLS connection (but socket is still open)
                    m_Received = 0;
                    return result;
                }
                else if (sec == SEC_I_RENEGOTIATE)
                {
                    // server wants to renegotiate TLS connection, not implemented here
                    return -1;
                }
                else if (sec != SEC_E_INCOMPLETE_MESSAGE)
                {
                    // some other schannel or TLS protocol error
                    return -1;
                }
                // otherwise sec == SEC_E_INCOMPLETE_MESSAGE which means need to read more data
            }
            // otherwise not enough data received to decrypt

            if (result != 0)
            {
                // some data is already copied to output buffer, so return that before blocking with recv
                break;
            }

            if (m_Received == sizeof(m_Incoming))
            {
                // server is sending too much garbage data instead of proper TLS packet
                return -1;
            }

            // wait for more ciphertext data from server
            int r = recv(m_Socket, m_Incoming + m_Received, sizeof(m_Incoming) - m_Received, 0);
            if (r == 0)
            {
                // server disconnected socket
                return 0;
            }
            else if (r < 0)
            {
                // error receiving data from socket
                return -1;
            }
            m_Received += r;
        }
    }

    return result;
}
