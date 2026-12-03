namespace OpenCertServer.Ca.Utils.X509;

using System.Formats.Asn1;
using System.Security.Cryptography;

/// <summary>
/// Represents an ASN.1 AlgorithmIdentifier value used in X.509 structures.
/// </summary>
/// <code>
/// AlgorithmIdentifier {ALGORITHM:IOSet } ::= SEQUENCE {
///     algorithm          ALGORITHM.&id({IOSet}),
///     parameters         ALGORITHM.&Type({IOSet}{@algorithm}) OPTIONAL
/// }
/// </code>
public class AlgorithmIdentifier : IAsnValue
{
    /// <summary>
    /// Initializes a new instance of the <see cref="AlgorithmIdentifier"/> class.
    /// </summary>
    public AlgorithmIdentifier(Oid algorithmOid, Oid? curveOid = null)
    {
        AlgorithmOid = algorithmOid;
        CurveOid = curveOid;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AlgorithmIdentifier"/> class.
    /// </summary>
    public AlgorithmIdentifier(AsnReader reader)
    {
        var sequenceReader = reader.ReadSequence();
        if (sequenceReader.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            sequenceReader = sequenceReader.ReadSequence();
        }

        AlgorithmOid = sequenceReader.ReadObjectIdentifier().InitializeOid();
        switch (AlgorithmOid.Value)
        {
            case Oids.EcPublicKey:
                // Skip parameters for EC (should be named curve OID)
                CurveOid = sequenceReader.ReadObjectIdentifier().InitializeOid();
                break;
            case Oids.RsaPss:
                // Skip parameters for RSA-PSS (should be a sequence)
                sequenceReader.ReadSequence();
                break;
            default:
                if (!Oids.IsPostQuantumSignatureOid(AlgorithmOid.Value))
                {
                    sequenceReader.ReadNull();
                }

                // Skip parameters for others (should be NULL)
                break;
        }

        sequenceReader.ThrowIfNotEmpty();
    }

    /// <summary>
    /// Gets the algorithm object identifier.
    /// </summary>
    public Oid AlgorithmOid { get; }

    /// <summary>
    /// Gets the elliptic curve object identifier when the algorithm uses EC parameters.
    /// </summary>
    public Oid? CurveOid { get; }

    /// <summary>
    /// Executes the Encode operation.
    /// </summary>
    public void Encode(AsnWriter writer, Asn1Tag? tag = null)
    {
        writer.PushSequence(tag);
        writer.WriteObjectIdentifier(AlgorithmOid.Value!);
        if (CurveOid?.Value != null)
        {
            writer.WriteObjectIdentifier(CurveOid.Value);
        }
        else if (!Oids.IsPostQuantumSignatureOid(AlgorithmOid.Value))
        {
            writer.WriteNull();
        }

        writer.PopSequence(tag);
    }
}
