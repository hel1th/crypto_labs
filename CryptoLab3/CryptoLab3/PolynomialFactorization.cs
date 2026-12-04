using System.Numerics;

namespace CryptoLab3;

public sealed partial class BinaryPolynomialService
{
    public static IReadOnlyList<BigInteger> Factorize(BigInteger polynomial)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(polynomial);

        var factors = new List<BigInteger>();
        var pending = new Stack<BigInteger>();
        pending.Push(polynomial);
        while (pending.Count > 0)
        {
            var current = pending.Pop();
            if (current.IsOne) continue;

            var factor = FindFactor(current);
            if (factor == current)
                factors.Add(current);
            else
            {
                Divide(current, factor, out var quotient);
                pending.Push(quotient);
                pending.Push(factor);
            }
        }
        factors.Sort();
        return factors;
    }

    private static BigInteger FindFactor(BigInteger polynomial)
    {
        const int x = 2;
        BigInteger power = x;
        int degree = Degree(polynomial);
        for (int d = 1; d <= degree / 2; d++)
        {
            power = SquareMod(power, polynomial);
            var divisor = PolynomialGcd(power ^ x, polynomial);
            if (divisor.IsOne) continue;
            if (divisor != polynomial) return divisor;

            for (int bit = 1; bit < degree; bit++)
            {
                BigInteger term = BigInteger.One << bit;
                BigInteger trace = term;
                for (int i = 1; i < d; i++)
                {
                    term = SquareMod(term, polynomial);
                    trace ^= term;
                }
                divisor = PolynomialGcd(trace, polynomial);
                if (!divisor.IsOne && divisor != polynomial) return divisor;
            }
        }
        return polynomial;
    }

    private static int Degree(BigInteger polynomial) => checked((int)polynomial.GetBitLength()) - 1;

    private static BigInteger SquareMod(BigInteger value, BigInteger modulus)
    {
        BigInteger square = 0;
        for (int bit = 0; value > 0; bit += 2, value >>= 1)
            if (!value.IsEven) square |= BigInteger.One << bit;
        return Divide(square, modulus, out _);
    }

    private static BigInteger PolynomialGcd(BigInteger a, BigInteger b)
    {
        while (!b.IsZero)
        {
            var remainder = Divide(a, b, out _);
            a = b;
            b = remainder;
        }
        return a;
    }

    private static BigInteger Divide(BigInteger value, BigInteger divisor, out BigInteger quotient)
    {
        quotient = 0;
        int divisorDegree = Degree(divisor);
        while (Degree(value) >= divisorDegree)
        {
            int shift = Degree(value) - divisorDegree;
            quotient |= BigInteger.One << shift;
            value ^= divisor << shift;
        }
        return value;
    }
}
