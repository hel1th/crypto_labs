using CryptoLab1.Core;

namespace CryptoLab3;

internal sealed class RijndaelKeyScheduler(int blockBytes, RijndaelRound round) : IKeyScheduler
{
    public byte[][] GenerateRoundKeys(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ должен содержать 16, 24 или 32 байта.", nameof(key));
        int rounds = Math.Max(blockBytes, key.Length) / 4 + 6;
        byte[] expanded = new byte[(rounds + 1) * blockBytes];
        key.CopyTo(expanded, 0);
        byte constant = 1;
        Span<byte> word = stackalloc byte[4];
        for (int i = key.Length; i < expanded.Length; i += 4)
        {
            expanded.AsSpan(i - 4, 4).CopyTo(word);
            if (i % key.Length == 0)
            {
                byte first = word[0];
                for (int j = 0; j < 3; j++)
                    word[j] = round.Substitute(word[j + 1]);
                word[3] = round.Substitute(first);
                word[0] ^= constant;
                constant = round.Multiply(constant, 2);
            }
            else if (key.Length == 32 && i % key.Length == 16)
            {
                for (int j = 0; j < 4; j++) word[j] = round.Substitute(word[j]);
            }
            for (int j = 0; j < 4; j++)
                expanded[i + j] = (byte)(expanded[i + j - key.Length] ^ word[j]);
        }

        var keys = new byte[rounds + 1][];
        for (int i = 0; i < keys.Length; i++)
            keys[i] = expanded.AsSpan(i * blockBytes, blockBytes).ToArray();
        return keys;
    }
}
