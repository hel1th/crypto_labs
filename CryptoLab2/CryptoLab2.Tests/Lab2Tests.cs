using CryptoLab2.Cryptanalysis;
using CryptoLab2.NumberTheory;
using CryptoLab2.Primality;
using CryptoLab2.Randomness;
using CryptoLab2.Rsa;

namespace CryptoLab2.Tests;

public class Lab2Tests
{
    private readonly NumberTheoryService numbers = new();

    [Fact]
    public void Arithmetic()
    {
        Assert.Equal(6, numbers.Gcd(48, 18));
        Assert.Equal(4, numbers.ModInverse(3, 11));
        Assert.Equal(2790, numbers.ModPow(65, 17, 3233));
    }

    [Fact]
    public void MillerRabin()
    {
        var test = new MillerRabinTest(numbers, new SystemRandomSource());
        Assert.True(test.Check(97, 0.99).IsProbablyPrime);
        Assert.False(test.Check(100, 0.99).IsProbablyPrime);
    }

    [Fact]
    public void WienerFindsSmallExponent()
    {
        var result = WienerAttackService.Attack(new RsaPublicKey(90581, 17993));
        Assert.NotNull(result.Recovered);
        Assert.Equal(5, result.Recovered.D);
    }

    [Fact]
    public void GeneratedKeyResistsWiener()
    {
        var rsa = new RsaService(RsaService.PrimalityTestKind.MillerRabin, 0.999999, 16,
            numbers, new SystemRandomSource(), new RsaKeyGenerationPolicy(10, 10000));
        var keys = rsa.RegenerateKeys();
        Assert.False(WienerAttackService.Attack(keys.PublicKey).Succeeded);
        Assert.Equal(65, rsa.DecryptRepresentative(rsa.EncryptRepresentative(65)));
    }

    [Fact]
    public async Task RsaFileRoundTrip()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var source = Path.Combine(dir.FullName, "source");
            var encrypted = Path.Combine(dir.FullName, "encrypted");
            var restored = Path.Combine(dir.FullName, "restored");
            var codec = new RsaBlockCodec(numbers);
            var data = new byte[33001];
            new Random(42).NextBytes(data);
            data[^1] = 0;
            await File.WriteAllBytesAsync(source, data);
            await codec.EncryptFileAsync(source, encrypted, new RsaPublicKey(3233, 17));
            await codec.DecryptFileAsync(encrypted, restored, new RsaPrivateKey(3233, 2753));
            using var stream = File.OpenRead(restored);
            Assert.Equal(data.Length, stream.Length);
            var buffer = new byte[4096];
            int count;
            while ((count = await stream.ReadAsync(buffer)) > 0)
                Assert.True(buffer.AsSpan(0, count).SequenceEqual(data.AsSpan((int)stream.Position - count, count)));
        }
        finally { dir.Delete(true); }
    }
}
