using CryptoLab1.Core;

namespace CryptoLab3;

public sealed class RijndaelCipher : ISymmetricCipher
{
    private readonly RijndaelRound round;
    private readonly IKeyScheduler scheduler;
    private byte[][]? roundKeys;
    public int BlockSizeBytes { get; }

    public RijndaelCipher(int blockSizeBytes, byte modulus = 0x1B)
    {
        if (blockSizeBytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBytes));
        BlockSizeBytes = blockSizeBytes;
        round = new RijndaelRound(modulus);
        scheduler = new RijndaelKeyScheduler(blockSizeBytes, round);
    }

    public void SetKey(byte[] key) => roundKeys = scheduler.GenerateRoundKeys(key);

    public byte[] Encrypt(byte[] block)
    {
        var output = new byte[BlockSizeBytes];
        Encrypt(block, output);
        return output;
    }

    public byte[] Decrypt(byte[] block)
    {
        var output = new byte[BlockSizeBytes];
        Decrypt(block, output);
        return output;
    }

    public void Encrypt(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var keys = PrepareBlock(input, output);
        var state = output[..BlockSizeBytes];
        RijndaelRound.AddKey(state, keys[0]);
        for (int i = 1; i < keys.Length; i++)
            round.Encrypt(state, keys[i], i == keys.Length - 1);
    }

    public void Decrypt(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var keys = PrepareBlock(input, output);
        var state = output[..BlockSizeBytes];
        RijndaelRound.AddKey(state, keys[^1]);
        for (int i = keys.Length - 2; i >= 0; i--)
            round.Decrypt(state, keys[i], i == 0);
    }

    private byte[][] PrepareBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var keys = roundKeys ?? throw new InvalidOperationException("Сначала задайте ключ.");
        if (input.Length != BlockSizeBytes || output.Length < BlockSizeBytes)
            throw new ArgumentException("Неверный размер блока или выходного буфера.");
        input.CopyTo(output);
        return keys;
    }
}
