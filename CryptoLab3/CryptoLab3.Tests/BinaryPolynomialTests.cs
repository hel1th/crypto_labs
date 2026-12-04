namespace CryptoLab3.Tests;

public sealed class BinaryPolynomialTests
{
    private readonly BinaryPolynomialService service = new();

    [Theory]
    [InlineData(0x57, 0x83, 0xD4)]
    [InlineData(0xFF, 0xFF, 0)]
    [InlineData(0x80, 0, 0x80)]
    public void AddsCoefficientsModuloTwo(byte left, byte right, byte expected)
    {
        Assert.Equal(expected, BinaryPolynomialService.Add(left, right));
    }

    [Theory]
    [InlineData(0x1B, true)]
    [InlineData(0x1D, true)]
    [InlineData(0x00, false)]
    [InlineData(0x01, false)]
    [InlineData(0x05, false)] // (x^4 + x + 1)^2
    public void ChecksDegreeEightModulus(byte modulus, bool expected)
    {
        Assert.Equal(expected, BinaryPolynomialService.IsIrreducible(modulus));
    }

    [Fact]
    public void FindsThirtyDistinctModuli()
    {
        var moduli = service.GetIrreducibleModuli();
        Assert.Equal(30, moduli.Count);
        Assert.Equal(30, moduli.Distinct().Count());
        Assert.Contains((byte)0x1B, moduli);
        Assert.Contains((byte)0x1D, moduli);
    }
}
