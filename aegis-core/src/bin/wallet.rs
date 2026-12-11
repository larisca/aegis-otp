use aegis_core::xmss::AegisWallet;

fn main() {
    let wallet = AegisWallet::generate_new();
    println!("=== NEW AEGIS POST-QUANTUM WALLET ===");
    println!("Address:  {}", wallet.address);
    println!("Mnemonic: {}", wallet.mnemonic_phrase);
    println!("=====================================");
}
