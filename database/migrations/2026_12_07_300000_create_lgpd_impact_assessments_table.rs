use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("lgpd_impact_assessments", |table| {
            table.id();
            table.string("title");
            // laravel-rust-lgpd-records ProcessingActivity, no foreign key so table order doesn't matter.
            table.big_integer("processing_activity_id").nullable().index();
            table.text("description").nullable();
            table.text("necessity").nullable();
            table.json("risks").nullable();
            table.text("dpo_opinion").nullable();
            table.string("status").length(10).default("draft");
            table.timestamp("approved_at").nullable();
            table.string("approved_by").nullable();
            table.timestamp("next_review_at").nullable().index();
            table.timestamp("created_at");
            table.timestamp("updated_at");
        })
        .await
}
