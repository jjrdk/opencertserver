using System.Collections.Immutable;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace OpenCertServer.Ca.Utils.Ca;

public class CertificateRequestSnapshot
{
    private readonly byte[] _extensions;
    private readonly byte[] _subjectName;

    public CertificateRequestSnapshot(CertificateRequest request)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var extension in request.CertificateExtensions)
            {
                extension.Encode(writer);
            }
        }
        _extensions = writer.Encode();
        writer.Reset();

        request.SubjectName.Encode(writer);
        _subjectName = writer.Encode();
        PublicKey = [.. request.PublicKey.ExportSubjectPublicKeyInfo()];
        HashAlgorithm = request.HashAlgorithm;
    }

    public IEnumerable<X509Extension> GetExtensions()
    {
        var reader = new AsnReader(_extensions, AsnEncodingRules.DER);
        var sequenceReader = reader.ReadSequence();
        while (sequenceReader.HasData)
        {
            yield return sequenceReader.DecodeExtension();
        }
    }

    public HashAlgorithmName HashAlgorithm { get; }

    public ImmutableArray<byte> PublicKey { get; }

    public X500DistinguishedName SubjectName { get { return new X500DistinguishedName(_subjectName.AsSpan()); } }
}
