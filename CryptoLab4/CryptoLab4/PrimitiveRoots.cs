using CryptoLab2.NumberTheory;

namespace CryptoLab4;

public static class PrimitiveRoots
{
    private static readonly NumberTheoryService MathService = new();

    public static IEnumerable<int> FindAll(int n)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(n, 2);
        if (n == 2) return [1];
        if (n == 4) return [3];

        // Остальные допустимые модули имеют вид p^k или 2p^k для нечётного p.
        int odd = n % 2 == 0 ? n / 2 : n;
        if (odd % 2 == 0 || MathService.Factorize(odd).Count != 1)
            return [];

        int phi = (int)MathService.TotientByFactorization(n);
        var primes = MathService.Factorize(phi).Select(f => (int)f.Prime).ToArray();
        int g = 2;
        while (MathService.Gcd(g, n) != 1 ||
               primes.Any(p => MathService.ModPow(g, phi / p, n) == 1))
            g++;

        return Powers(g, n, phi, primes);
    }

    private static IEnumerable<int> Powers(int g, int n, int phi, int[] primes)
    {
        // Вычёркиваем показатели, не взаимно простые с ф(n).
        var skip = new bool[phi];
        foreach (int p in primes)
            for (long i = p; i < phi; i += p)
                skip[i] = true;

        long power = 1;
        for (int i = 1; i < phi; i++)
        {
            power = power * g % n;
            if (!skip[i])
                yield return (int)power;
        }
    }
}
