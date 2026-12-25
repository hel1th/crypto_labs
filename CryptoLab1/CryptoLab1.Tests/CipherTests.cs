using CryptoLab1.Core;
using CryptoLab1.Des;
using CryptoLab1.Deal;

namespace CryptoLab1.Tests;

public class CipherTests
{
    [Fact]
    public void DesExample()
    {
        var des = DesCipherFactory.Create();
        des.SetKey(Convert.FromHexString("133457799BBCDFF1"));
        var block = Convert.FromHexString("0123456789ABCDEF");
        Assert.Equal("85E813540F0AB405", Convert.ToHexString(des.Encrypt(block)));
    }

    [Fact]
    public void TripleDesExample()
    {
        var des = new TripleDesCipher();
        des.SetKey(Convert.FromHexString("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123"));
        var block = Convert.FromHexString("FEDCBA9876543210");
        var encrypted = des.Encrypt(block);
        Assert.Equal("0737F6C53750D4A4", Convert.ToHexString(encrypted));
        Assert.Equal(block, des.Decrypt(encrypted));
    }

    [Fact]
    public void DealRoundTrip()
    {
        var deal = DealCipherFactory.Create();
        deal.SetKey(new byte[16]);
        byte[] block = "0123456789ABCDEF"u8.ToArray();
        Assert.Equal(block, deal.Decrypt(deal.Encrypt(block)));
    }

    [Fact]
    public void ModesAndPaddings()
    {
        byte[] data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0];
        foreach (var mode in Enum.GetValues<CipherMode>())
        foreach (var padding in Enum.GetValues<PaddingMode>())
        {
            var context = new CryptoContext(new TripleDesCipher(), new byte[16], mode, padding);
            Assert.Equal(data, context.Decrypt(context.Encrypt(data)));
        }
    }

    [Fact]
    public async Task FileKeepsTrailingZeros()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var source = Path.Combine(dir.FullName, "source");
            var encrypted = Path.Combine(dir.FullName, "encrypted");
            var restored = Path.Combine(dir.FullName, "restored");
            var context = new CryptoContext(new byte[8], CipherMode.CBC, PaddingMode.Zeros);
            byte[] data = [65, 0, 0];
            await File.WriteAllBytesAsync(source, data);
            await context.EncryptFileAsync(source, encrypted);
            await context.DecryptFileAsync(encrypted, restored);
            using var stream = File.OpenRead(restored);
            Assert.Equal(data.Length, stream.Length);
            var block = new byte[3];
            await stream.ReadExactlyAsync(block);
            Assert.Equal(data, block);
        }
        finally { dir.Delete(true); }
    }
}
