using System.Numerics;
using CryptoLab2.NumberTheory;
using CryptoLab2.Randomness;

namespace CryptoLab2.Primality;

public sealed class FermatTest(INumberTheoryService numbers, IRandomSource randomSource)
    : ProbabilisticPrimalityTest(numbers, randomSource)
{
    protected override double? SingleRoundErrorBound => null;
    protected override bool PassesIteration(BigInteger candidate, BigInteger basis, object? context)
    {
        return Numbers.ModPow(basis, candidate - 1, candidate) == 1;
    }
}
