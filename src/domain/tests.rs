use super::*;

#[test]
fn names_are_trimmed_and_cannot_be_empty() {
    assert_eq!(
        Name::new("  Banco Sintético  ").unwrap().as_str(),
        "Banco Sintético"
    );
    assert_eq!(Name::new("   ").unwrap_err(), DomainError::EmptyName);
    assert_eq!(Name::new("").unwrap_err(), DomainError::EmptyName);
}

#[test]
fn bin_prefixes_preserve_leading_zeros_and_validate_digits() {
    assert_eq!(BinPrefix::new("000001").unwrap().as_str(), "000001");
    assert_eq!(BinPrefix::new("4").unwrap().as_str(), "4");
    assert_eq!(BinPrefix::new("12345678").unwrap().as_str(), "12345678");

    assert_eq!(
        BinPrefix::new("").unwrap_err(),
        DomainError::InvalidBinPrefix
    );
    assert_eq!(
        BinPrefix::new("123456789").unwrap_err(),
        DomainError::InvalidBinPrefix
    );
    assert_eq!(
        BinPrefix::new("12A456").unwrap_err(),
        DomainError::InvalidBinPrefix
    );
    assert_eq!(
        BinPrefix::new(" 00001").unwrap_err(),
        DomainError::InvalidBinPrefix
    );
}

#[test]
fn terminal_ids_follow_the_switch_identity_rule() {
    assert_eq!(TerminalId41::new("TERM0001").unwrap().as_str(), "TERM0001");
    assert_eq!(
        TerminalId41::new("TERMINAL00000002").unwrap().as_str(),
        "TERMINAL00000002"
    );
    assert_eq!(
        TerminalId41::new("TERM0001   ").unwrap().as_str(),
        "TERM0001"
    );
    assert_eq!(
        TerminalId41::new(" term0001").unwrap().as_str(),
        " term0001"
    );
    assert_eq!(TerminalId41::new("term0001").unwrap().as_str(), "term0001");

    assert_eq!(
        TerminalId41::new("TERM001").unwrap_err(),
        DomainError::InvalidTerminalId
    );
    assert_eq!(
        TerminalId41::new("TERMINAL000000003").unwrap_err(),
        DomainError::InvalidTerminalId
    );
    assert_eq!(
        TerminalId41::new("TERM00\t1").unwrap_err(),
        DomainError::InvalidTerminalId
    );
    assert_eq!(
        TerminalId41::new("        ").unwrap_err(),
        DomainError::InvalidTerminalId
    );
    assert_eq!(
        TerminalId41::new("TERMÑ001").unwrap_err(),
        DomainError::InvalidTerminalId
    );
}

#[test]
fn pans_are_synthetic_digit_strings() {
    assert_eq!(
        Pan::new("0000010000000001").unwrap().as_str(),
        "0000010000000001"
    );
    assert_eq!(Pan::new("123456789012").unwrap().as_str(), "123456789012");
    assert_eq!(
        Pan::new("1234567890123456789").unwrap().as_str(),
        "1234567890123456789"
    );

    assert_eq!(
        Pan::new("12345678901").unwrap_err(),
        DomainError::InvalidPan
    );
    assert_eq!(
        Pan::new("12345678901234567890").unwrap_err(),
        DomainError::InvalidPan
    );
    assert_eq!(
        Pan::new("12345678901A").unwrap_err(),
        DomainError::InvalidPan
    );
}

#[test]
fn card_expiry_is_bounded() {
    let expiry = CardExpiry::new(2030, 12).unwrap();
    assert_eq!(expiry.year(), 2030);
    assert_eq!(expiry.month(), 12);

    assert!(CardExpiry::new(2000, 1).is_ok());
    assert!(CardExpiry::new(2099, 12).is_ok());
    assert_eq!(
        CardExpiry::new(1999, 12).unwrap_err(),
        DomainError::InvalidExpiryYear
    );
    assert_eq!(
        CardExpiry::new(2100, 12).unwrap_err(),
        DomainError::InvalidExpiryYear
    );
    assert_eq!(
        CardExpiry::new(2030, 0).unwrap_err(),
        DomainError::InvalidExpiryMonth
    );
    assert_eq!(
        CardExpiry::new(2030, 13).unwrap_err(),
        DomainError::InvalidExpiryMonth
    );
}

#[test]
fn text_enums_round_trip_their_canonical_names() {
    assert_eq!(Currency::Cop.as_str(), "COP");
    assert_eq!(AccountType::Savings.as_str(), "SAVINGS");
    assert_eq!(AccountType::Checking.as_str(), "CHECKING");
    assert_eq!(AccountType::Credit.as_str(), "CREDIT");
    assert_eq!(AccountStatus::Active.as_str(), "ACTIVE");
    assert_eq!(AccountStatus::Blocked.as_str(), "BLOCKED");
    assert_eq!(AccountStatus::Closed.as_str(), "CLOSED");
    assert_eq!(CardStatus::Active.as_str(), "ACTIVE");
    assert_eq!(CardStatus::Blocked.as_str(), "BLOCKED");
    assert_eq!(CardStatus::Expired.as_str(), "EXPIRED");

    assert_eq!(AccountType::try_from("SAVINGS"), Ok(AccountType::Savings));
    assert_eq!(AccountStatus::try_from("CLOSED"), Ok(AccountStatus::Closed));
    assert_eq!(CardStatus::try_from("EXPIRED"), Ok(CardStatus::Expired));
    assert_eq!(Currency::try_from("COP"), Ok(Currency::Cop));

    assert_eq!(
        AccountType::try_from("savings").unwrap_err(),
        DomainError::InvalidAccountType
    );
    assert_eq!(
        AccountStatus::try_from("OPEN").unwrap_err(),
        DomainError::InvalidAccountStatus
    );
    assert_eq!(
        CardStatus::try_from("VALID").unwrap_err(),
        DomainError::InvalidCardStatus
    );
    assert_eq!(
        Currency::try_from("USD").unwrap_err(),
        DomainError::InvalidCurrency
    );
}

#[test]
fn accounts_require_a_credit_limit_only_for_credit() {
    let savings = NewAccount::new(
        AccountType::Savings,
        Currency::Cop,
        AccountStatus::Active,
        100_000,
        80_000,
        None,
    )
    .unwrap();
    assert_eq!(savings.account_type(), AccountType::Savings);
    assert_eq!(savings.credit_limit_cents(), None);

    let credit = NewAccount::new(
        AccountType::Credit,
        Currency::Cop,
        AccountStatus::Active,
        0,
        2_000_000,
        Some(2_000_000),
    )
    .unwrap();
    assert_eq!(credit.credit_limit_cents(), Some(2_000_000));

    assert_eq!(
        NewAccount::new(
            AccountType::Credit,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            None
        )
        .unwrap_err(),
        DomainError::MissingCreditLimit
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Credit,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            Some(-1)
        )
        .unwrap_err(),
        DomainError::NegativeCreditLimit
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Checking,
            Currency::Cop,
            AccountStatus::Active,
            0,
            0,
            Some(1)
        )
        .unwrap_err(),
        DomainError::UnexpectedCreditLimit
    );
    assert_eq!(
        NewAccount::new(
            AccountType::Savings,
            Currency::Cop,
            AccountStatus::Active,
            -1,
            0,
            None
        )
        .unwrap_err(),
        DomainError::NegativeBalance
    );
}

#[test]
fn new_entities_reject_non_positive_references() {
    assert_eq!(
        NewBin::new("400000", 0).unwrap_err(),
        DomainError::InvalidReferenceId
    );
    assert_eq!(
        NewTerminal::new("TERM0001", -1).unwrap_err(),
        DomainError::InvalidReferenceId
    );
    let expiry = CardExpiry::new(2030, 1).unwrap();
    assert_eq!(
        NewCard::new("4000000000000002", 0, 1, CardStatus::Active, expiry).unwrap_err(),
        DomainError::InvalidReferenceId
    );
    assert_eq!(
        NewCard::new("4000000000000002", 1, 0, CardStatus::Active, expiry).unwrap_err(),
        DomainError::InvalidReferenceId
    );
}

#[test]
fn new_entities_expose_their_validated_fields() {
    let issuer = NewIssuer::new("Emisor").unwrap();
    assert_eq!(issuer.name().as_str(), "Emisor");

    let merchant = NewMerchant::new("Comercio").unwrap();
    assert_eq!(merchant.name().as_str(), "Comercio");

    let bin = NewBin::new("000001", 1).unwrap();
    assert_eq!(bin.prefix().as_str(), "000001");
    assert_eq!(bin.issuer_id(), 1);

    let terminal = NewTerminal::new("TERM0001", 2).unwrap();
    assert_eq!(terminal.terminal_id().as_str(), "TERM0001");
    assert_eq!(terminal.merchant_id(), 2);

    let expiry = CardExpiry::new(2030, 1).unwrap();
    let card = NewCard::new("0000010000000001", 3, 4, CardStatus::Active, expiry).unwrap();
    assert_eq!(card.pan().as_str(), "0000010000000001");
    assert_eq!(card.bin_id(), 3);
    assert_eq!(card.account_id(), 4);
    assert_eq!(card.status(), CardStatus::Active);
    assert_eq!(card.expiry(), expiry);
}
