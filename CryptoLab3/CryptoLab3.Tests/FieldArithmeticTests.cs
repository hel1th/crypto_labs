using System.Numerics;

namespace CryptoLab3.Tests;

public sealed class FieldArithmeticTests
{
    private readonly BinaryPolynomialService field = new();

    [Fact]
    public void MultipliesAndInverts()
    {
        Assert.Equal(0xFE, field.Multiply(0x57, 0x13, 0x1B));
        foreach (byte modulus in field.GetIrreducibleModuli())
        for (int i = 1; i < 256; i++)
            Assert.Equal(1, field.Multiply((byte)i, field.Inverse((byte)i, modulus), modulus));
        Assert.Throws<ArgumentException>(() => field.Multiply(0, 0, 1));
        Assert.Throws<ArgumentException>(() => field.Inverse(1, 1));
        Assert.Throws<ArgumentException>(() => field.Inverse(0, 0x1B));
    }

    [Fact]
    public void FactorsWithMultiplicity()
    {
        Assert.Empty(BinaryPolynomialService.Factorize(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => BinaryPolynomialService.Factorize(0));
        Assert.Equal([19, 19], BinaryPolynomialService.Factorize(0x105));
        // (x^3+x+1)(x^3+x^2+1)
        Assert.Equal([11, 13], BinaryPolynomialService.Factorize(127));
        Assert.Equal(Enumerable.Repeat(new BigInteger(3), 128),
            BinaryPolynomialService.Factorize((BigInteger.One << 128) | 1));
        foreach (byte modulus in field.GetIrreducibleModuli())
            Assert.Equal([256 + modulus], BinaryPolynomialService.Factorize(256 + modulus));
    }
}
