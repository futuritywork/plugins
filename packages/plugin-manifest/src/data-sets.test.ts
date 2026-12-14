import { describe, expect, test } from "bun:test";
import { DataDeclarationSchema } from "./data-sets";
import { meridianData } from "./fixtures";

function problems(value: unknown): string[] {
  const result = DataDeclarationSchema.safeParse(value);
  return result.success ? [] : result.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`);
}

describe("Data set declarations", () => {
  test("two data sets and a link between them pass with the declaration intact", () => {
    const result = DataDeclarationSchema.safeParse(meridianData());

    expect(result.success).toBe(true);
    expect(result.data).toEqual(meridianData());
  });

  test("a connection that holds no data sets is declared with an empty list", () => {
    const errors = problems({ dataSets: [] });

    expect(errors).toEqual([]);
  });

  test("ids taken from a vendor's own resource names, in mixed case with digits, are accepted", () => {
    const data = meridianData();
    data.dataSets[0]!.id = "invoiceInstallments";
    data.dataSets[1]!.id = "CustomersV3";
    data.links = [{ from: { dataSet: "invoiceInstallments", field: "customer_id" }, to: { dataSet: "CustomersV3", field: "id" } }];

    const errors = problems(data);

    expect(errors).toEqual([]);
  });

  test("two ids that differ only in case are rejected", () => {
    const data = meridianData();
    data.dataSets[0]!.id = "Customers";
    data.links = [];

    const errors = problems(data);

    expect(errors).toEqual([`dataSets.1.id: data set id "customers" differs from "Customers" only in case`]);
  });

  test.each(["2orders", "order-lines", "dbo.orders", "o".repeat(65)])("the id %s is rejected", (id) => {
    const data = meridianData();
    data.dataSets[1]!.id = id;
    data.links = [];

    const errors = problems(data);

    expect(errors).toHaveLength(1);
    expect(errors[0]).toStartWith("dataSets.1.id: must start with a letter");
  });

  test("a field declared twice in one data set is rejected", () => {
    const data = meridianData();
    data.dataSets[1]!.fields.push({ name: "name", type: "string" });

    const errors = problems(data);

    expect(errors).toEqual([`dataSets.1.fields.2.name: field "name" is declared twice in data set "customers"`]);
  });

  test("a field type outside the fixed list is rejected", () => {
    const data = meridianData();
    Object.assign(data.dataSets[0]!.fields[3]!, { type: "money" });

    const errors = problems(data);

    expect(errors).toHaveLength(1);
    expect(errors[0]).toStartWith("dataSets.0.fields.3.type:");
  });

  test("a link from a field its data set does not declare is rejected", () => {
    const data = meridianData();
    data.links![0]!.from.field = "client_id";

    const errors = problems(data);

    expect(errors).toEqual([`links.0.from.field: "client_id" is not a declared field of data set "orders"`]);
  });
});
