using System.Security.Cryptography;

namespace CryptoLab2.Randomness;

public sealed class SystemRandomSource : IRandomSource
{
    public void Fill(Span<byte> destination)
    {
        RandomNumberGenerator.Fill(destination);
    }
}
