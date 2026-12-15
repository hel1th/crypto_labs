namespace CryptoLab4.Tests;

public class Lab4Tests
{
    [Fact]
    public void RootsMatchDirectSearch()
    {
        for (int n = 2; n <= 150; n++)
        {
            var units = Enumerable.Range(1, n - 1).Where(x => Gcd(x, n) == 1).ToArray();
            var expected = units.Where(x =>
            {
                int power = x;
                int order = 1;
                while (power != 1)
                {
                    power = power * x % n;
                    order++;
                }
                return order == units.Length;
            });
            Assert.Equal(expected, PrimitiveRoots.FindAll(n).Order());
        }

        static int Gcd(int a, int b) => b == 0 ? a : Gcd(b, a % b);
    }

    [Fact]
    public void InvalidModulusIsRejected() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimitiveRoots.FindAll(1));

    [Theory]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void ParticipantsGetSameKey(int size)
    {
        var alice = new DiffieHellman();
        var bob = new DiffieHellman();
        byte[] key = alice.GetKey(bob.PublicKey, size);
        Assert.Equal(size, key.Length);
        Assert.Equal(key, bob.GetKey(alice.PublicKey, size));
    }

    [Fact]
    public void InvalidPublicKeyIsRejected() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new DiffieHellman().GetKey(1, 16));
}
